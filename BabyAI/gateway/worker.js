// BABY AI WEB GATEWAY: your own tiny private web-fetcher on Cloudflare Workers (free plan).
// Why: browsers block apps from reading other websites directly. This does the fetching for Baby AI.
// Only requests that carry YOUR secret token are served. Set the token as a Worker secret named TOKEN.
// Endpoints: /think (POST, the AI brain)  /search?q=  /read?url=  /yt?url=  /feed?url=  /sec?ticker=  /audio?url= (public podcast / audio files only)
// Optional variable CONTACT = your email (the SEC asks for it) and ALLOWED_ORIGIN = your app address.

const UA = 'Mozilla/5.0 (compatible; BabyAI-Gateway/1.0)';
const json = (o, code, cors) => new Response(JSON.stringify(o), { status: code, headers: { 'Content-Type': 'application/json', ...cors } });
const entities = s => s.replace(/&amp;/g, '&').replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&quot;/g, '"').replace(/&#39;|&apos;/g, "'")
  .replace(/&#(\d+);/g, (_, n) => String.fromCodePoint(+n)).replace(/&nbsp;/g, ' ');

export function htmlToText(html) {
  const title = ((html.match(/<title[^>]*>([\s\S]*?)<\/title>/i) || [])[1] || '').trim();
  const body = html.replace(/<(script|style|noscript|svg|nav|footer|header)[\s\S]*?<\/\1>/gi, ' ').replace(/<!--[\s\S]*?-->/g, ' ')
    .replace(/<\/(p|div|li|h\d|tr|br)>|<br\s*\/?>/gi, '\n').replace(/<[^>]+>/g, ' ');
  return { title: entities(title), text: entities(body).replace(/[ \t]+/g, ' ').replace(/\n\s*\n+/g, '\n').trim() };
}

export function parseSearch(html) {
  const out = []; const re = /<a[^>]+class="result__a"[^>]+href="([^"]+)"[^>]*>([\s\S]*?)<\/a>[\s\S]*?(?:class="result__snippet"[^>]*>([\s\S]*?)<\/a>)?/g; let m;
  while ((m = re.exec(html)) && out.length < 8) {
    let url = m[1]; const u = url.match(/uddg=([^&]+)/); if (u) url = decodeURIComponent(u[1]); if (url.startsWith('//')) url = 'https:' + url;
    if (!/^https?:\/\//.test(url)) continue;
    out.push({ url, title: entities(m[2].replace(/<[^>]+>/g, '')).trim(), snippet: entities((m[3] || '').replace(/<[^>]+>/g, '')).trim() });
  }
  return out;
}

export function parseCaptionXml(xml) {
  return entities([...xml.matchAll(/<text[^>]*>([\s\S]*?)<\/text>/g)].map(m => m[1].replace(/<[^>]+>/g, '')).join(' ')).replace(/\s+/g, ' ').trim();
}

export function parseFeed(xml) {
  const title = entities(((xml.match(/<title[^>]*>(?:<!\[CDATA\[)?([\s\S]*?)(?:\]\]>)?<\/title>/) || [])[1] || '').trim());
  const items = []; const re = /<(item|entry)[\s>][\s\S]*?<\/\1>/g; let m;
  const tag = (b, t) => entities(((b.match(new RegExp('<' + t + '[^>]*>(?:<!\\[CDATA\\[)?([\\s\\S]*?)(?:\\]\\]>)?</' + t + '>')) || [])[1] || '').replace(/<[^>]+>/g, ' ')).replace(/\s+/g, ' ').trim();
  while ((m = re.exec(xml)) && items.length < 15) {
    const b = m[0]; const link = (b.match(/<link[^>]*href="([^"]+)"/) || [])[1] || tag(b, 'link');
    const enc = (b.match(/<enclosure[^>]+url="([^"]+)"/) || [])[1] || '';
    items.push({ title: tag(b, 'title'), link, audio: enc, date: tag(b, 'pubDate') || tag(b, 'updated') || tag(b, 'published'), summary: (tag(b, 'description') || tag(b, 'summary') || tag(b, 'content')).slice(0, 600) });
  }
  return { title, items };
}

export function buildFilings(sub, cik) {
  const r = sub.filings && sub.filings.recent; if (!r) return [];
  const want = new Set(['8-K', '10-K', '10-Q', '6-K', '20-F', 'S-1', 'DEF 14A', '4']); const out = [];
  for (let i = 0; i < r.form.length && out.length < 8; i++) if (want.has(r.form[i]))
    out.push({ form: r.form[i], date: r.filingDate[i], url: `https://www.sec.gov/Archives/edgar/data/${Number(cik)}/${r.accessionNumber[i].replace(/-/g, '')}/${r.primaryDocument[i]}` });
  return out;
}

function okUrl(u) {
  let x; try { x = new URL(u); } catch (e) { throw new Error('bad link'); }
  if (!/^https?:$/.test(x.protocol)) throw new Error('only http/https links');
  if (/^(localhost|127\.|10\.|192\.168\.|169\.254\.|0\.)/.test(x.hostname) || x.hostname.endsWith('.local')) throw new Error('blocked address');
  return x.toString();
}

async function read(u) {
  const r = await fetch(okUrl(u), { headers: { 'User-Agent': UA, 'Accept-Language': 'en' }, redirect: 'follow' });
  if (!r.ok) throw new Error('site answered ' + r.status);
  const t = r.headers.get('content-type') || ''; if (!/text|html|xml|json/.test(t)) throw new Error('not a text page');
  const { title, text } = htmlToText((await r.text()).slice(0, 1500000));
  return { url: r.url || u, title, text: text.slice(0, 20000) };
}

async function search(q) {
  const r = await fetch('https://html.duckduckgo.com/html/?q=' + encodeURIComponent(q), { headers: { 'User-Agent': UA } });
  if (!r.ok) throw new Error('search answered ' + r.status);
  return { results: parseSearch(await r.text()) };
}

async function feed(u) {
  const r = await fetch(okUrl(u), { headers: { 'User-Agent': UA } }); if (!r.ok) throw new Error('feed answered ' + r.status);
  return parseFeed((await r.text()).slice(0, 1500000));
}

async function sec(ticker, env) {
  const h = { 'User-Agent': 'BabyAI ' + (env.CONTACT || 'contact@example.com') };
  if (!/^[A-Za-z.\-]{1,6}$/.test(ticker)) throw new Error('bad ticker');
  const map = await (await fetch('https://www.sec.gov/files/company_tickers.json', { headers: h })).json();
  const row = Object.values(map).find(x => x.ticker.toUpperCase() === ticker.toUpperCase()); if (!row) throw new Error('ticker not found at the SEC');
  const cik = String(row.cik_str).padStart(10, '0');
  const sub = await (await fetch(`https://data.sec.gov/submissions/CIK${cik}.json`, { headers: h })).json();
  return { name: row.title, cik, filings: buildFilings(sub, cik) };
}

const NO_DOWNLOAD = /(^|\.)(youtube\.com|youtu\.be|tiktok\.com|instagram\.com|facebook\.com|fb\.watch|x\.com|twitter\.com|vimeo\.com|spotify\.com|truthsocial\.com)$/;
async function audio(u, cors) {
  const url = okUrl(u);
  if (NO_DOWNLOAD.test(new URL(url).hostname)) throw new Error('I do not download audio from that platform. Play it in a tab and let Baby AI listen to the tab instead.');
  const r = await fetch(url, { headers: { 'User-Agent': UA } }); if (!r.ok) throw new Error('site answered ' + r.status);
  const t = r.headers.get('content-type') || ''; if (!/^(audio\/|application\/ogg)/.test(t)) throw new Error('that link is not an audio file');
  const len = Number(r.headers.get('content-length') || 0); if (!len || len > 40 * 1024 * 1024) throw new Error('audio must be under 40 MB and report its size');
  return new Response(r.body, { status: 200, headers: { 'Content-Type': t, ...cors } });
}

async function yt(u) {
  const id = (u.match(/(?:v=|youtu\.be\/|shorts\/)([\w-]{11})/) || [])[1]; if (!id) throw new Error('no video id in that link');
  const page = await (await fetch('https://www.youtube.com/watch?v=' + id, { headers: { 'User-Agent': UA, 'Accept-Language': 'en', Cookie: 'CONSENT=YES+1' } })).text();
  const title = entities(((page.match(/<title>([\s\S]*?)<\/title>/) || [])[1] || '').replace(/ - YouTube$/, '').trim());
  const m = page.match(/"captionTracks":(\[[\s\S]*?\])/); if (!m) throw new Error('this video has no captions I can reach');
  const tracks = JSON.parse(m[1]); const t = tracks.find(x => /^en/.test(x.languageCode)) || tracks[0];
  const xml = await (await fetch(t.baseUrl.replace(/\\u0026/g, '&'), { headers: { 'User-Agent': UA } })).text();
  const text = parseCaptionXml(xml); if (!text) throw new Error('captions were empty');
  return { url: 'https://youtu.be/' + id, title, text: text.slice(0, 20000) };
}

// The "server room": your own AI model running on Cloudflare's GPUs through Workers AI. Open models only.
export async function think(body, env) {
  if (!env.AI) throw new Error('the AI binding is missing. In the Worker: Settings > Bindings > Add > Workers AI, name it AI');
  const model = env.MODEL || '@cf/meta/llama-3.1-8b-instruct';
  const messages = [{ role: 'system', content: String(body.system || '').slice(0, 6000) }];
  for (const m of (body.messages || []).slice(-12)) messages.push({ role: m.role === 'assistant' ? 'assistant' : 'user', content: String(m.content || '').slice(0, 6000) });
  const out = await env.AI.run(model, { messages, max_tokens: Math.min(Number(body.max_tokens) || 400, 1000) });
  const text = (out && (out.response || (out.choices && out.choices[0] && out.choices[0].message && out.choices[0].message.content) || (out.result && out.result.response))) || '';
  if (!text) throw new Error('the model returned nothing');
  return { text: String(text), model };
}

export default {
  async fetch(req, env) {
    const cors = { 'Access-Control-Allow-Origin': env.ALLOWED_ORIGIN || '*', 'Access-Control-Allow-Headers': 'Authorization, Content-Type', 'Access-Control-Allow-Methods': 'GET,POST,OPTIONS' };
    if (req.method === 'OPTIONS') return new Response(null, { headers: cors });
    if (!env.TOKEN || req.headers.get('Authorization') !== 'Bearer ' + env.TOKEN) return json({ error: 'unauthorized' }, 401, cors);
    const u = new URL(req.url);
    try {
      if (u.pathname === '/think' && req.method === 'POST') return json(await think(await req.json(), env), 200, cors);
      if (u.pathname === '/read') return json(await read(u.searchParams.get('url') || ''), 200, cors);
      if (u.pathname === '/search') return json(await search(u.searchParams.get('q') || ''), 200, cors);
      if (u.pathname === '/audio') return await audio(u.searchParams.get('url') || '', cors);
      if (u.pathname === '/feed') return json(await feed(u.searchParams.get('url') || ''), 200, cors);
      if (u.pathname === '/sec') return json(await sec(u.searchParams.get('ticker') || '', env), 200, cors);
      if (u.pathname === '/yt') return json(await yt(u.searchParams.get('url') || ''), 200, cors);
      return json({ ok: true, endpoints: ['/think', '/search', '/read', '/yt', '/feed', '/sec', '/audio'] }, 200, cors);
    } catch (e) { return json({ error: e.message }, 502, cors); }
  }
};
