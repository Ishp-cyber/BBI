const assert = require('assert');
const { Baby, totp, totpStep, b32enc, tierOf } = require('../web/core.js');
const memStore = () => { const m = new Map(); return { get: async k => m.get(k), set: async (k, v) => { m.set(k, v); } }; };

function fakeNet() {
  const files = new Map(); let n = 0; const log = [];
  const R = (code, body) => new Response(typeof body === 'object' && !(body instanceof Uint8Array) ? JSON.stringify(body) : body, { status: code });
  const f = async (url, o = {}) => {
    log.push((o.method || 'GET') + ' ' + url);
    if (url.includes('wikipedia.org')) return R(200, { query: { pages: { 1: { index: 1, title: 'Sidechain compression', fullurl: 'https://en.wikipedia.org/wiki/Sidechain', extract: 'Sidechain compression ducks one signal using another. '.repeat(5) } } } });
    if (url.startsWith('https://gw.example')) {
      if (o.headers.Authorization !== 'Bearer gwtok') return R(401, { error: 'unauthorized' });
      if (url.includes('/think')) { const b = JSON.parse(o.body); return R(200, { text: 'cloud reply to: ' + b.messages.at(-1).content.slice(0, 30) }); }
      if (url.includes('/search')) return R(200, { results: [{ url: 'https://site.com/a', title: 'A' }, { url: 'https://site.com/b', title: 'B' }] });
      if (url.includes('/sec')) return R(200, { name: 'Tesla, Inc.', cik: '1', filings: [{ form: '8-K', date: '2026-10-02', url: 'https://www.sec.gov/Archives/edgar/data/1/x/a.htm' }] });
      if (url.includes('/yt')) return R(200, { title: 'Mix tutorial', text: 'In this video we learn how to mix vocals with compression and EQ. '.repeat(4) });
      return R(200, { url: 'https://site.com/x', title: 'Page', text: 'Mastering for streaming means targeting around minus fourteen LUFS. '.repeat(4) });
    }
    const m = new URL(url).pathname.match(/^\/repos\/([^/]+\/[^/]+)\/contents\/?(.*)$/);
    if (!m || m[1] !== 'me/store') return R(404, { message: 'Not Found' });
    if (o.headers.Authorization !== 'Bearer tok') return R(401, {});
    const name = m[2], method = o.method || 'GET';
    if (method === 'GET' && !name) return files.size ? R(200, [...files].map(([k, v]) => ({ name: k, sha: v.sha }))) : R(404, { message: 'This repository is empty.' });
    if (method === 'GET') return files.has(name) ? R(200, files.get(name).bytes) : R(404, {});
    const b = JSON.parse(o.body);
    if (method === 'PUT') {
      if (files.has(name) && files.get(name).sha !== b.sha) return R(409, {});
      files.set(name, { bytes: Uint8Array.from(Buffer.from(b.content, 'base64')), sha: 's' + (++n) }); return R(200, {});
    }
    if (method === 'DELETE') { files.delete(name); return R(200, {}); }
  };
  f.files = files; f.log = log; return f;
}

(async () => {
  const net = fakeNet();
  const mk = (store) => new Baby(store, { iter: 1000, fetch: net });
  const PW = 'correct horse battery';

  // setup + wrong passphrase + lockout
  const s1 = memStore(); const a = mk(s1);
  await assert.rejects(a.setup('short'), /10 characters/);
  await a.setup(PW); a.lock();
  const a2 = mk(s1);
  for (let i = 0; i < 3; i++) await assert.rejects(a2.unlock('wrong passphrase!'), /denied/);
  await assert.rejects(a2.unlock(PW), /Locked/);
  console.log('ok setup + lockout');

  // device A: fresh unlock (time travel past lockout)
  let t = Date.now(); const A = new Baby(s1, { iter: 1000, fetch: net, now: () => t });
  t += 6 * 60000; await A.unlock(PW); assert(A.warn === 3);
  assert((await A.handle('/audit')).includes('failed_logins'));
  await A.handle('/teach kick | sidechain the bass to the kick drum');
  assert((await A.handle('/recall sidechain')).includes('kick'));
  console.log('ok teach/recall + intruder log');

  // compact / restore
  await A.add('memory', 'old', 'x'.repeat(400) + ' loudnessnormalization master');
  A.data.items.at(-1).ts -= 90 * 864e5;
  assert.equal(await A.compact(), 1);
  assert(A.recall('loudnessnormalization').length === 1);
  const id = A.data.items.at(-1).id.slice(0, 6);
  assert((await A.handle('/restore ' + id)).length > 400);
  console.log('ok compact/restore');

  // brain (no key, then key)
  delete A.sec.brain; assert((await A.handle('hello')).includes('not available'));
  A.sec.brain = 'cloud'; assert((await A.handle('hello')).includes('needs my web gateway'));
  A.sec.web = { url: 'https://gw.example', token: 'gwtok' }; assert((await A.handle('hello there')).startsWith('cloud reply to: hello there'));
  A.sec.web.token = 'bad'; assert((await A.handle('hello again')).includes('did not answer'));
  A.sec.web.token = 'gwtok';
  // if the server room is unreachable but the on-device brain is downloaded, fall back to it
  A.sec.localModel = 'x'; A.localBrain = { generate: async () => 'fallback from my own device' }; A.sec.web.token = 'bad';
  assert((await A.handle('still there')).includes('fallback from my own device')); A.sec.web.token = 'gwtok'; delete A.localBrain; delete A.sec.localModel; delete A.sec.web;
  console.log('ok brain (server room + fallback)');

  // own on-device brain (fake model) works with no key and no internet
  const seen = []; A.localBrain = { generate: async (sys, msgs, max) => { seen.push(sys); return 'local says hi'; } };
  A.sec.brain = 'local';
  assert.equal(await A.handle('what do you know about kick drums'), 'local says hi');
  assert(seen[0].includes('sidechain'), 'local brain got recalled memory');
  A.sec.brain = 'cloud'; delete A.localBrain;
  console.log('ok own brain');

  // ---- labs, lessons, web, languages (scripted fake brain)
  {
    const L = A; L.sec.brain = 'local'; let rev = 0, alwaysFail = false; const prompts = [];
    L.localBrain = { generate: async (sys, msgs) => {
      prompts.push(sys); const u = msgs.at(-1).content;
      if (sys.startsWith('You are a strict reviewer')) return alwaysFail || ++rev === 1 ? 'FAIL no example given' : 'PASS looks complete';
      if (sys.startsWith('In one sentence')) return 'Always include an example.';
      if (u.includes('Problems found')) return 'improved draft with example';
      if (sys.startsWith('Write concise')) return 'NOTES: ' + u.slice(0, 30);
      return 'first draft';
    } };
    const r = await L.handle('/task explain sidechain compression');
    assert(r.includes('improved draft') && r.includes('passed after 2 attempt'), r);
    assert(L.data.items.some(i => i.ns === 'projects' && i.title.startsWith('Done:')), 'finished product stored');
    assert(!L.data.items.some(i => i.ns === 'labs' && !i.del), 'lab cleaned up');
    // failing task stores a lesson, and the lesson is shown to the brain next time
    alwaysFail = true; const r2 = await L.handle('/task write a haiku about snare drums');
    assert(r2.includes('did NOT save'), r2); alwaysFail = false;
    assert(L.data.items.some(i => i.ns === 'failures' && i.body.includes('Always include an example')));
    prompts.length = 0; await L.handle('write a haiku about snare drums please');
    assert(prompts.at(-1).includes('Do NOT repeat'), 'lesson injected into next answer');
    // admin correction
    await L.handle('what is a limiter'); await L.handle('/wrong a limiter stops peaks, it is not a reverb');
    prompts.length = 0; await L.handle('tell me what a limiter is'); assert(prompts.at(-1).includes('not a reverb'));
    await L.handle('/good'); assert(L.trainingData().includes('"role":"assistant"'));
    // web: Wikipedia only (no gateway)
    assert((await L.handle('/web sidechain compression')).startsWith('Learned from the web'));
    assert(L.data.items.some(i => i.ns === 'library' && i.title.includes('Sidechain')));
    assert((await L.handle('/read https://x.com')).includes('gateway'));
    // web: with own gateway
    L.sec.web = { url: 'https://gw.example', token: 'gwtok' };
    const w2 = await L.handle('/web loudness'); assert(w2.includes('site.com'), w2);
    assert((await L.handle('/yt https://youtu.be/abcdefghijk')).startsWith('Learned'));
    L.sec.web.token = 'wrong'; assert((await L.handle('/read https://x.com')).includes('Could not read'));
    L.sec.web.token = 'gwtok';
    // study queue
    await L.handle('/queue eq basics, vocal chains'); assert((await L.handle('/queue')).includes('vocal chains'));
    assert((await L.handle('/study 1')).includes('eq basics')); assert(!(await L.handle('/queue')).includes('eq basics'));
    // language
    await L.handle('/language es'); prompts.length = 0; await L.handle('hola'); assert(prompts.at(-1).includes('Reply in Spanish'));
    await L.handle('/language en'); delete L.sec.web; delete L.localBrain; L.sec.brain = 'cloud';
    console.log('ok labs, lessons, web, queue, language');
  }

  // ---- slang dictionary and learning new words
  {
    const S = A; S.sec.brain = 'local'; const seen = []; S.localBrain = { generate: async (sys) => { seen.push(sys); return 'ok'; } };
    assert(S.recall('whats up greeting').some(i => i.id.startsWith('seed-slang')), 'seeded slang is searchable');
    assert((await S.handle('rizzler means somebody with a lot of charm')).includes('I will remember'));
    assert((await S.handle('/recall rizzler')).includes('charm'));
    await S.handle('yo what is a rizzler'); assert(seen.at(-1).includes('rizzler'), 'learned word is recalled for the brain');
    assert(seen.at(-1).includes('ask what it means'), 'told to ask when it does not understand');
    await S.handle('/means mid | not great, average'); assert((await S.handle('/recall average')).includes('mid'));
    delete S.localBrain; S.sec.brain = 'cloud';
    console.log('ok slang');
  }

  // ---- smart link: carry settings to a new device
  {
    const { packLink, unpackLink, newPasskey } = require('../web/core.js');
    const pk = newPasskey(); assert(/^[A-Z2-9]{4}(-[A-Z2-9]{4}){2}$/.test(pk));
    const tok = await packLink({ web: { url: 'https://gw.example', token: 'gwtok' }, gh: { repo: 'me/store', token: 'tok' } }, pk, 1000, 1000);
    assert(!tok.includes('gwtok') && !tok.includes('gw.example'), 'link does not show secrets');
    const o = await unpackLink(tok, pk.toLowerCase().replace(/-/g, ' '), 1000, 2000); assert.equal(o.web.token, 'gwtok'); assert.equal(o.gh.repo, 'me/store');
    await assert.rejects(unpackLink(tok, 'AAAA-BBBB-CCCC', 1000, 2000), /passkey does not open/);
    await assert.rejects(unpackLink(tok, pk, 1000, 1000 + 16 * 60000), /expired/);
    A.sec.web = { url: 'https://gw.example', token: 'gwtok' }; const L2 = await A.linkCreate(); assert(L2.token.length > 100 && L2.passkey);
    delete A.sec.web; console.log('ok smart link');
  }

  // ---- ears: learn from transcribed audio
  {
    const E = A; E.sec.brain = 'local'; E.sec.web = { url: 'https://gw.example', token: 'gwtok' };
    E.localBrain = { generate: async (sys, msgs) => 'NOTES: ' + msgs.at(-1).content.slice(0, 25) };
    const speech = 'Today we talk about sidechain compression and how the kick drum ducks the bass line so the mix stays clear. '.repeat(3);
    const r = await E.learnTranscript('mixing lecture', speech);
    assert(r.includes('I listened') && r.includes('NOTES:'), r);
    assert(E.data.items.some(i => i.ns === 'library' && i.title.startsWith('Heard:') && i.body.includes('Speech recognition can make mistakes')));
    assert(E.takeCard().sources[0].domain.includes('heard by me'));
    assert((await E.learnTranscript('silence', 'uh')).includes('could not hear'));
    assert((await E.handle('/listen https://pod.com/a.mp3')).includes('not available'));
    E.ears = { transcribeBuffer: async ab => 'podcast text about mastering for streaming platforms and loudness targets and true peak limits. '.repeat(2) };
    const orig = net.bytes; E.fetch = async (u, o) => u.includes('/audio') ? new Response(new Uint8Array([1, 2, 3])) : net(u, o);
    assert((await E.handle('/listen https://pod.com/a.mp3')).includes('I listened'));
    E.fetch = net; delete E.ears; delete E.localBrain; delete E.sec.web; E.sec.brain = 'cloud';
    console.log('ok ears');
  }

  // ---- one-time key code (TOTP) and key-code login
  assert.equal(await totp('GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ', 59000), '287082', 'RFC 6238 vector');
  assert.equal(b32enc(new TextEncoder().encode('12345678901234567890')), 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ');
  {
    let now = 1_800_000_000_000; const st = memStore(); const K = new Baby(st, { iter: 1000, fetch: net, now: () => now });
    await K.setup(PW); const sec = K.pkBegin();
    await assert.rejects(K.pkActivate('000000'), /did not match/);
    await K.pkActivate(await totp(sec, now)); assert(K.pkOn()); K.lock();
    const K2 = new Baby(st, { iter: 1000, fetch: net, now: () => now });
    await assert.rejects(K2.unlock(PW), /denied/);                      // passphrase alone is not enough
    now += 31000; const code = await totp(sec, now);
    await K2.unlock(PW, code); assert(K2.pkOn()); K2.lock();            // passphrase + code opens it
    await assert.rejects(K2.unlock(PW, code), /denied/);                // same code can't be reused
    now += 31000; await K2.unlock(PW, await totp(sec, now));
    assert((await K2.handle('/audit')).includes('login_blocked'), 'blocked login was logged');
    console.log('ok key code lock');
  }

  // ---- proof from the source
  assert.equal(tierOf('https://x.com/elonmusk/status/1', 'did @elonmusk say this'), 'primary');
  assert.equal(tierOf('https://x.com/randomguy/status/1', 'did @elonmusk say this'), 'social');
  assert.equal(tierOf('https://www.sec.gov/Archives/a.htm', 'x'), 'primary');
  assert.equal(tierOf('https://ir.tesla.com/press-release/q3', 'x'), 'primary');
  assert.equal(tierOf('https://www.reuters.com/a', 'x'), 'wire');
  {
    const J = A, claim = 'Tesla delivered 462,890 vehicles in the third quarter';
    const txt = (extra) => `Tesla delivered 462,890 vehicles in the third quarter of 2026. ${extra} More text follows about production and deliveries.`;
    let c = J.judge(claim, [{ url: 'https://www.sec.gov/f/a.htm', text: txt('Filed with the SEC.') }, { url: 'https://www.cnbc.com/a', text: txt('Shares rose.') }]);
    assert.equal(c.level, 'confirmed'); assert.equal(c.sources[0].tier, 'primary');
    c = J.judge(claim, [{ url: 'https://www.cnbc.com/a', text: txt('Shares rose sharply on the news, analysts noted.') }, { url: 'https://www.bbc.com/b', text: 'Electric carmaker Tesla delivered 462,890 vehicles in the third quarter, a new company record, said a person familiar with it.' }, { url: 'https://www.wsj.com/c', text: 'Sources: Tesla delivered 462,890 vehicles in the third quarter, up from last year, according to deliveries data.' }]);
    assert.equal(c.level, 'reported', JSON.stringify(c.sources.map(s => [s.domain, s.support, s.echoOf])));
    const copy = txt('Syndicated wire copy about the delivery numbers that is identical everywhere.');
    c = J.judge(claim, ['https://www.cnbc.com/a', 'https://www.bbc.com/b', 'https://www.wsj.com/c'].map(u => ({ url: u, text: copy })));
    assert.equal(c.level, 'weak'); assert(c.note.includes('repeat another source') && c.note.includes('leak or rumor'), c.note);
    c = J.judge(claim, [{ url: 'https://www.cnbc.com/a', text: 'Tesla delivered 412,000 vehicles in the third quarter.' }]); assert.equal(c.level, 'none', 'wrong number must not support');
    c = J.judge(claim, [{ url: 'https://random.blog/a', text: 'Totally unrelated cooking recipe with garlic.' }]); assert.equal(c.level, 'none');
    // end to end with the gateway + SEC mock
    J.sec.web = { url: 'https://gw.example', token: 'gwtok' };
    const out = await J.handle('/prove $TSLA mastering for streaming means targeting around minus fourteen LUFS');
    const card = J.takeCard(); assert(card && card.type === 'evidence' && card.level === 'confirmed', out + JSON.stringify(card && card.level));
    assert(card.sources.some(s => s.domain === 'sec.gov' && s.tier === 'primary'));
    delete J.sec.web; console.log('ok proof from source');
  }

  // sync: device A pushes, device B (new store, same passphrase) pulls and merges
  A.sec.gh = { repo: 'me/store', token: 'tok' };
  console.log(await A.handle('/sync'));
  assert(net.files.has('salt') && net.files.has('world.000'));
  const B = mk(memStore()); await B.setup(PW); B.sec.gh = { repo: 'me/store', token: 'tok' };
  await B.handle('/teach only on phone | the phone learned this offline');
  console.log(await B.handle('/sync'));
  assert((await B.handle('/recall sidechain')).includes('kick'), 'B got A items');
  console.log(await A.handle('/sync'));
  assert((await A.handle('/recall phone')).includes('offline'), 'A got B items');
  // forget propagates
  const fid = A.recall('phone')[0].id.slice(0, 6); await A.handle('/forget ' + fid); await A.handle('/sync'); await B.handle('/sync');
  assert((await B.handle('/recall phone offline')).includes('Nothing'));
  // wrong passphrase on cloud copy
  const C = mk(memStore()); await C.setup('another long passphrase'); C.sec.gh = { repo: 'me/store', token: 'tok' };
  assert((await C.handle('/sync')).includes('different passphrase'));
  // bad token
  A.sec.gh.token = 'bad'; assert((await A.handle('/sync')).includes('refused'));
  // data at rest is encrypted
  const raw = Buffer.from(await s1.get('world')).toString('latin1'); assert(!raw.includes('sidechain'));
  console.log(A.status());
  console.log('ALL TESTS PASSED');
})().catch(e => { console.error('FAIL', e); process.exit(1); });
