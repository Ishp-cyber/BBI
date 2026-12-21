#!/usr/bin/env python3
"""
BABY AI app. Run it (or BabyAI.exe) and your browser opens the Baby AI interface.
PC:    opens automatically at http://localhost:8765  (no certificate warning)
Phone: open https://<PC address>:8443 on the same Wi-Fi (the address is shown in Settings).
Engine lives in babyai.py. This file is only the app + interface.
"""
import os, re, sys, json, time, ssl, socket, base64, hmac, secrets, threading, webbrowser, ipaddress, datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import babyai as B

LOCAL_PORT, LAN_PORT = 8765, 8443
LOCK = threading.RLock()
SESSIONS = {}
SESSION_IDLE = 1800
KEY_FILE = os.path.join(B.HOME, "api_key.txt")
TLS_DIR = os.path.join(B.HOME, "tls")
W = None


# ----------------------------------------------------------------- helpers
def lan_ip():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("10.255.255.255", 1))
        return s.getsockname()[0]
    except Exception:
        return "127.0.0.1"
    finally:
        s.close()


def totp(secret, t=None, step=30):
    h = hmac.new(base64.b32decode(secret), int((t or time.time()) // step).to_bytes(8, "big"), "sha1").digest()
    o = h[-1] & 15
    return f"{(int.from_bytes(h[o:o+4], 'big') & 0x7fffffff) % 10**6:06d}"


def totp_ok(secret, code):
    code = re.sub(r"\D", "", code or "")
    return any(hmac.compare_digest(totp(secret, time.time() + d * 30), code) for d in (-1, 0, 1))


def make_cert(ip):
    cp, kp, ipf = (os.path.join(TLS_DIR, n) for n in ("cert.pem", "key.pem", "ip.txt"))
    if all(os.path.exists(p) for p in (cp, kp, ipf)) and open(ipf).read() == ip:
        return cp, kp
    from cryptography import x509
    from cryptography.x509.oid import NameOID
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    os.makedirs(TLS_DIR, exist_ok=True)
    key = rsa.generate_private_key(65537, 2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "BabyAI")])
    san = [x509.DNSName("localhost"), x509.IPAddress(ipaddress.ip_address("127.0.0.1")), x509.IPAddress(ipaddress.ip_address(ip))]
    now = datetime.datetime.utcnow()
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now - datetime.timedelta(days=1))
            .not_valid_after(now + datetime.timedelta(days=800))
            .add_extension(x509.SubjectAlternativeName(san), False).sign(key, hashes.SHA256()))
    open(cp, "wb").write(cert.public_bytes(serialization.Encoding.PEM))
    open(kp, "wb").write(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL,
                                           serialization.NoEncryption()))
    open(ipf, "w").write(ip)
    return cp, kp


def locked():
    return time.time() < float(W.get("locked_until", 0))


def fail(why):
    n = int(W.get("fails", 0)) + 1
    W.put("fails", n)
    W.log("unknown", "login_FAILED", f"{why} attempt {n}")
    if n >= B.MAX_FAILS:
        W.put("locked_until", time.time() + B.LOCK_SECONDS)
        W.put("fails", 0)
        W.store("security", "Lockout", f"{B.MAX_FAILS} failed logins at {time.ctime()} ({why})")
        return {"error": "Access denied. Locked for 5 minutes."}
    return {"error": "Access denied."}


# ----------------------------------------------------------------- server
class H(BaseHTTPRequestHandler):
    timeout = 30

    def log_message(self, *a): pass

    def local(self): return self.client_address[0] in ("127.0.0.1", "::1")

    def out(self, code, obj, ctype="application/json", cookie=None):
        data = obj if isinstance(obj, bytes) else json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        if cookie:
            self.send_header("Set-Cookie", cookie)
        self.end_headers()
        self.wfile.write(data)

    def sess(self):
        m = re.search(r"bt=([\w-]+)", self.headers.get("Cookie", ""))
        tok = m.group(1) if m else None
        s = SESSIONS.get(tok)
        if s and time.time() - s["last"] < SESSION_IDLE:
            s["last"] = time.time()
            return tok, s
        SESSIONS.pop(tok, None)
        return None, None

    def do_GET(self):
        if self.path in ("/", "/index.html"):
            return self.out(200, PAGE.encode(), "text/html; charset=utf-8")
        if self.path == "/api/state":
            _, s = self.sess()
            return self.out(200, {"setup": not W.get("hash"), "local": self.local(), "face": bool(W.get("face")),
                                  "totp": bool(W.get("totp")), "authed": bool(s),
                                  "lan": f"https://{lan_ip()}:{LAN_PORT}", "brain": bool(os.environ.get("ANTHROPIC_API_KEY")),
                                  "repo": W.get("repo") or ""})
        self.out(404, {"error": "not found"})

    def do_POST(self):
        try:
            n = min(int(self.headers.get("Content-Length", 0)), 200_000)
            d = json.loads(self.rfile.read(n) or b"{}")
        except Exception:
            return self.out(400, {"error": "bad request"})
        try:
            with LOCK:
                self.route(d)
        except Exception as e:
            self.out(500, {"error": f"{type(e).__name__}: {e}"})

    def route(self, d):
        p = self.path
        if p == "/api/setup":
            if W.get("hash") or not self.local():
                return self.out(403, {"error": "Setup is only allowed once, on the PC."})
            pw = d.get("pw", "")
            if len(pw) < 10:
                return self.out(400, {"error": "Use at least 10 characters."})
            salt = secrets.token_bytes(16)
            W.put("salt", salt.hex()); W.put("hash", B._hash(pw, salt)); W.log("system", "admin_created")
            for t, b in B.SEED_SECURITY:
                W.store("skills", "Security: " + t, b)
            return self.out(200, {"ok": True})
        if p == "/api/login":
            if not W.get("hash"):
                return self.out(400, {"error": "Not set up yet."})
            if locked():
                return self.out(429, {"error": "Locked. Try again later."})
            if not self.local() and not W.get("totp"):
                return self.out(403, {"error": "Phone access is off. On the PC open Settings and set up the phone code."})
            if not hmac.compare_digest(B._hash(d.get("pw", ""), bytes.fromhex(W.get("salt"))), W.get("hash")):
                return self.out(401, fail("wrong passphrase"))
            if self.local() and W.get("face"):
                ok, msg = B.face_verify(W)
                if not ok:
                    return self.out(401, fail("face " + msg))
            if not self.local() and not totp_ok(W.get("totp"), d.get("code")):
                return self.out(401, fail("bad phone code"))
            W.put("fails", 0)
            W.log("admin", "login_ok", "pc" if self.local() else "phone " + self.client_address[0])
            tok = secrets.token_urlsafe(32)
            SESSIONS[tok] = {"s": B.Session(W, d["pw"]), "last": time.time(), "local": self.local()}
            return self.out(200, {"ok": True}, cookie=f"bt={tok}; HttpOnly; SameSite=Strict; Path=/" +
                            ("; Secure" if getattr(self.server, "is_tls", False) else ""))
        tok, s = self.sess()
        if not s:
            return self.out(401, {"error": "Please unlock first."})
        if p == "/api/logout":
            SESSIONS.pop(tok, None); return self.out(200, {"ok": True})
        if p == "/api/cmd":
            text = (d.get("text") or "").strip()[:4000]
            cmd = text.split(" ")[0]
            if cmd in ("/pull", "/voice", "/exit", "/face"):
                return self.out(200, {"reply": "That command isn't available here. Use Settings."})
            try:
                return self.out(200, {"reply": B.handle(s["s"], text)})
            except SystemExit as e:
                return self.out(200, {"reply": str(e)})
            except Exception as e:
                W.store("failures", "Command error", f"{text[:80]} -> {e}")
                return self.out(200, {"reply": f"Something failed: {e} (logged so I can learn from it)."})
        if p == "/api/key" and s["local"]:
            k = (d.get("key") or "").strip()
            open(KEY_FILE, "w").write(k); os.environ["ANTHROPIC_API_KEY"] = k
            return self.out(200, {"reply": "Brain key saved on this PC."})
        if p == "/api/totp" and s["local"]:
            if d.get("action") == "start":
                sec = base64.b32encode(secrets.token_bytes(20)).decode()
                W.put("totp_pending", sec)
                return self.out(200, {"secret": sec, "uri": f"otpauth://totp/BabyAI?secret={sec}&issuer=BabyAI"})
            sec = W.get("totp_pending")
            if sec and totp_ok(sec, d.get("code")):
                W.put("totp", sec)
                return self.out(200, {"reply": "Phone code is active. You can now log in from your phone."})
            return self.out(400, {"error": "That code didn't match. Check the phone's clock and try again."})
        if p == "/api/face" and s["local"]:
            if d.get("action") == "enroll":
                return self.out(200, {"reply": B.face_enroll(W)})
            ok, msg = B.face_verify(W) if W.get("face") else (False, "not enrolled")
            return self.out(200, {"reply": f"Face check: {'OK' if ok else 'FAILED'} ({msg})"})
        if p == "/api/repo" and s["local"]:
            W.put("repo", (d.get("repo") or "").strip()); return self.out(200, {"reply": "Cloud repo saved."})
        if p == "/api/quit" and s["local"]:
            self.out(200, {"reply": "Shutting down."})
            def bye():
                try:
                    if W.get("repo"): B.cloud_push(W, s["s"].pw)
                finally:
                    os._exit(0)
            threading.Timer(0.5, bye).start()
            return
        self.out(403, {"error": "Not allowed from this device."})


def start_lan(ip):
    cp, kp = make_cert(ip)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(cp, kp)
    srv = ThreadingHTTPServer(("0.0.0.0", LAN_PORT), H)
    srv.socket = ctx.wrap_socket(srv.socket, server_side=True, do_handshake_on_connect=False)
    srv.is_tls = True
    srv.handle_error = lambda *a: None
    threading.Thread(target=srv.serve_forever, daemon=True).start()


def main():
    global W
    os.makedirs(B.HOME, exist_ok=True)
    if os.path.exists(KEY_FILE):
        os.environ["ANTHROPIC_API_KEY"] = open(KEY_FILE).read().strip()
    try:
        srv = ThreadingHTTPServer(("127.0.0.1", LOCAL_PORT), H)
    except OSError:
        webbrowser.open(f"http://localhost:{LOCAL_PORT}")   # already running
        return
    srv.is_tls = False
    srv.handle_error = lambda *a: None
    W = B.World()
    try:
        start_lan(lan_ip())
    except Exception as e:
        W.log("system", "phone_listener_failed", str(e))
    threading.Timer(1.0, lambda: webbrowser.open(f"http://localhost:{LOCAL_PORT}")).start()
    srv.serve_forever()


PAGE = r'''<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover">
<meta name="theme-color" content="#0b1020"><title>Baby AI</title>
<style>
:root{--bg:#0b1020;--panel:#141b33;--line:#243056;--txt:#e8ecff;--dim:#8b96c4;--acc:#6c8cff;--ok:#38d39f;--bad:#ff6b81}
*{box-sizing:border-box}html,body{height:100%;margin:0}
body{background:radial-gradient(1200px 600px at 20% -10%,#1b2650,var(--bg));color:var(--txt);font:16px system-ui,Segoe UI,sans-serif;display:flex;flex-direction:column}
.card{margin:auto;width:min(92vw,380px);background:var(--panel);border:1px solid var(--line);border-radius:18px;padding:26px;text-align:center}
.logo{font-size:44px}h1{margin:.2em 0}p{color:var(--dim)}
input,button,textarea{font:inherit;color:var(--txt)}
input{width:100%;padding:13px;margin:8px 0;background:#0e1530;border:1px solid var(--line);border-radius:12px}
button{background:var(--acc);border:0;border-radius:12px;padding:12px 16px;cursor:pointer}
button.ghost{background:#1c2547;border:1px solid var(--line)}button:disabled{opacity:.5}
#err{color:var(--bad);min-height:1.4em;margin-top:6px}
header{display:flex;align-items:center;gap:10px;padding:max(10px,env(safe-area-inset-top)) 14px 10px;border-bottom:1px solid var(--line)}
header b{font-size:18px}.dot{width:9px;height:9px;border-radius:50%;background:var(--ok)}header .sp{flex:1}
#chat{flex:1;overflow:auto;padding:14px;display:flex;flex-direction:column;gap:10px}
.msg{max-width:86%;padding:10px 14px;border-radius:16px;white-space:pre-wrap;word-wrap:break-word;line-height:1.4}
.me{align-self:flex-end;background:var(--acc)}.ai{align-self:flex-start;background:var(--panel);border:1px solid var(--line)}
.sys{align-self:center;color:var(--dim);font-size:14px;text-align:center}
#chips{display:flex;gap:8px;overflow-x:auto;padding:6px 14px}#chips button{white-space:nowrap;padding:8px 12px;font-size:14px}
#bar{display:flex;gap:8px;padding:8px 14px max(12px,env(safe-area-inset-bottom))}
#bar input{margin:0;flex:1}#talk.on{background:var(--ok);color:#042}
dialog{background:var(--panel);color:var(--txt);border:1px solid var(--line);border-radius:18px;width:min(94vw,460px)}
dialog::backdrop{background:#000a}dialog h3{margin-top:0}dialog section{margin:14px 0;padding-top:12px;border-top:1px solid var(--line)}
code{background:#0e1530;padding:2px 6px;border-radius:6px;word-break:break-all}small{color:var(--dim)}
</style></head><body>
<div id="auth" class="card"><div class="logo">🧠</div><h1>Baby AI</h1><p id="amsg"></p>
<input id="pw" type="password" placeholder="Admin passphrase" autocomplete="current-password">
<input id="code" inputmode="numeric" placeholder="6-digit phone code" style="display:none">
<button id="go" style="width:100%;margin-top:6px">Unlock</button><div id="err"></div></div>

<div id="app" style="display:none;flex:1;min-height:0;flex-direction:column">
<header><span class="dot"></span><b>Baby AI</b><span class="sp"></span>
<button class="ghost" id="talk">🎙 Talk</button><button class="ghost" id="gear">⚙</button></header>
<div id="chat"></div>
<div id="chips"></div>
<div id="bar"><input id="msg" placeholder="Tell me something, or teach me…" autocomplete="off">
<button class="ghost" id="mic">🎤</button><button id="send">Send</button></div></div>

<dialog id="set"><h3>Settings</h3>
<section><b>Brain key</b><br><small>Needed so I can think. Get one at console.anthropic.com. Saved only on this PC.</small>
<input id="key" type="password" placeholder="Anthropic API key"><button id="savekey">Save key</button></section>
<section><b>Phone</b><br><small>Same Wi-Fi, open this on your phone (accept the one-time certificate warning):</small><br>
<code id="lan"></code><br><small>Then add the phone code below, so only your phone can log in.</small><br>
<button class="ghost" id="t1" style="margin-top:8px">Set up phone code</button>
<div id="t2" style="display:none"><small>In an authenticator app (Google/Microsoft Authenticator) choose “enter a setup key” and type:</small><br>
<code id="sec"></code><input id="tc" inputmode="numeric" placeholder="Code from the app"><button id="t3">Confirm</button></div></section>
<section><b>Face lock (PC)</b><br><button class="ghost" id="fe">Enroll my face</button> <button class="ghost" id="ft">Test</button></section>
<section><b>GitHub storage</b><br><small>URL of your PRIVATE storage repo</small>
<input id="repo" placeholder="https://github.com/you/baby-storage.git"><button id="saverepo">Save</button> <button class="ghost" id="sync">Sync now</button></section>
<section><button class="ghost" id="lock">Lock</button> <button class="ghost" id="quit">Quit Baby AI</button> <button class="ghost" id="close">Close</button></section>
<div id="sres"></div></dialog>

<script>
const $=id=>document.getElementById(id);let st={},talk=false,speaking=false,rec=null;
const SR=window.SpeechRecognition||window.webkitSpeechRecognition;
async function api(p,b){try{const r=await fetch(p,{method:b?'POST':'GET',headers:{'Content-Type':'application/json'},body:b?JSON.stringify(b):undefined});return await r.json()}catch(e){return{error:'Connection problem'}}}
function add(c,t){const d=document.createElement('div');d.className='msg '+c;d.textContent=t;$('chat').appendChild(d);$('chat').scrollTop=1e9;return d}
async function init(){st=await api('/api/state');
 if(st.authed)return openApp();
 $('amsg').textContent=st.setup?'Welcome. Create your admin passphrase (10+ characters). Only you will know it.':(st.local?(st.face?'Unlock with your passphrase, then look at the camera.':'Enter your admin passphrase.'):'Enter your passphrase and the code from your authenticator app.');
 $('go').textContent=st.setup?'Create passphrase':'Unlock';$('code').style.display=(!st.local&&!st.setup)?'block':'none'}
$('go').onclick=async()=>{$('err').textContent='';$('go').disabled=true;
 const pw=$('pw').value;let r;
 if(st.setup){r=await api('/api/setup',{pw});if(r.ok)r=await api('/api/login',{pw})}else r=await api('/api/login',{pw,code:$('code').value});
 $('go').disabled=false;if(r.ok){$('pw').value='';openApp()}else $('err').textContent=r.error||'Failed'};
$('pw').onkeydown=e=>{if(e.key==='Enter')$('go').click()};
const CH=[['📊 Status','/status'],['🔒 Security log','/audit'],['🔌 Connections','/connect'],['🗜 Compact','/compact'],['☁ Sync','/sync'],['🧪 Reflect','/reflect'],
['🌐 Learn a web page',()=>{const u=prompt('Paste the web page link');if(u)send('/learnurl '+u)}],
['▶ Learn a YouTube video',()=>{const u=prompt('Paste the YouTube link');if(u)send('/learnyt '+u)}],
['📝 Teach me',()=>{const t=prompt('Title');if(!t)return;const b=prompt('What should I learn?');if(b)send('/teach '+t+' | '+b)}]];
function openApp(){$('auth').style.display='none';$('app').style.display='flex';
 if(!$('chips').children.length)CH.forEach(([n,a])=>{const b=document.createElement('button');b.className='ghost';b.textContent=n;b.onclick=()=>typeof a==='string'?send(a):a();$('chips').appendChild(b)});
 if(!$('chat').children.length){add('ai',"Hi brother. I'm awake. Tell me things, teach me, or ask me anything. Tap 🎙 Talk and we can just speak.");
  if(!st.brain)add('sys','I have no brain key yet. Open ⚙ Settings and paste your Anthropic key so I can think.')}}
async function send(t){t=(t||$('msg').value).trim();if(!t)return'';$('msg').value='';add('me',t);const w=add('ai','…');
 const r=await api('/api/cmd',{text:t});const rep=r.reply||r.error||'(no answer)';w.textContent=rep;if(r.error&&/unlock/i.test(r.error))location.reload();
 if(talk||speakNext){speak(rep)}return rep}
let speakNext=false;
function speak(t,cb){if(!window.speechSynthesis){cb&&cb();return}speechSynthesis.cancel();speaking=true;const u=new SpeechSynthesisUtterance(t.slice(0,600));u.onend=u.onerror=()=>{speaking=false;cb&&cb()};speechSynthesis.speak(u)}
function listen(onText,onEnd){if(!SR){add('sys','This browser has no speech recognition. Use Chrome or Edge.');return false}
 rec=new SR();rec.lang=navigator.language||'en-US';let got=false;
 rec.onresult=e=>{got=true;onText(e.results[0][0].transcript)};
 rec.onerror=e=>{if(e.error!=='no-speech'&&e.error!=='aborted'){add('sys','Mic problem: '+e.error+(e.error==='not-allowed'?' (allow the microphone; on a phone you must use the https address)':''));setTalk(false)}};
 rec.onend=()=>onEnd&&onEnd(got);rec.start();return true}
$('mic').onclick=()=>{speakNext=true;listen(t=>{$('msg').value=t;send()},()=>{})};
function loop(){if(!talk||speaking)return;listen(async t=>{if(/stop talking/i.test(t)){setTalk(false);speak('Okay.');return}const r=await send(t);speak(r,loop)},got=>{if(talk&&!got&&!speaking)loop()})}
function setTalk(v){talk=v;$('talk').classList.toggle('on',v);$('talk').textContent=v?'🎙 Listening':'🎙 Talk';if(v){speakNext=true;loop()}else{try{rec&&rec.abort()}catch(e){}speechSynthesis.cancel()}}
$('talk').onclick=()=>setTalk(!talk);$('send').onclick=()=>{speakNext=false;send()};$('msg').onkeydown=e=>{if(e.key==='Enter'){speakNext=false;send()}};
$('gear').onclick=async()=>{st=await api('/api/state');$('lan').textContent=st.lan;$('repo').value=st.repo;$('sres').textContent='';$('set').showModal()};
$('close').onclick=()=>$('set').close();
const note=r=>$('sres').textContent=r.reply||r.error||'';
$('savekey').onclick=async()=>{note(await api('/api/key',{key:$('key').value}));$('key').value='';st.brain=true};
$('t1').onclick=async()=>{const r=await api('/api/totp',{action:'start'});if(r.secret){$('sec').textContent=r.secret;$('t2').style.display='block'}else note(r)};
$('t3').onclick=async()=>note(await api('/api/totp',{action:'confirm',code:$('tc').value}));
$('fe').onclick=async()=>{$('sres').textContent='Look at the camera…';note(await api('/api/face',{action:'enroll'}))};
$('ft').onclick=async()=>{$('sres').textContent='Look at the camera…';note(await api('/api/face',{action:'test'}))};
$('saverepo').onclick=async()=>note(await api('/api/repo',{repo:$('repo').value}));
$('sync').onclick=async()=>{$('sres').textContent='Syncing…';note(await api('/api/cmd',{text:'/sync'}))};
$('lock').onclick=async()=>{await api('/api/logout',{});location.reload()};
$('quit').onclick=async()=>{if(confirm('Quit Baby AI? It will back up first.')){await api('/api/quit',{});document.body.textContent='Baby AI has shut down. You can close this tab.'}};
init();
</script></body></html>'''

if __name__ == "__main__":
    main()
