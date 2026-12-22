const assert = require('assert');
const { Baby } = require('../web/core.js');
const memStore = () => { const m = new Map(); return { get: async k => m.get(k), set: async (k, v) => { m.set(k, v); } }; };

function fakeNet() {
  const files = new Map(); let n = 0; const log = [];
  const R = (code, body) => new Response(typeof body === 'object' && !(body instanceof Uint8Array) ? JSON.stringify(body) : body, { status: code });
  const f = async (url, o = {}) => {
    log.push((o.method || 'GET') + ' ' + url);
    if (url.includes('api.anthropic.com')) {
      const b = JSON.parse(o.body); return R(200, { content: [{ type: 'text', text: 'mock reply to: ' + b.messages.at(-1).content.slice(0, 30) }] });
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
  assert((await A.handle('hello')).includes('brain key'));
  A.sec.apiKey = 'k'; assert((await A.handle('hello there')).startsWith('mock reply'));
  assert((await A.handle('/research mixing')).startsWith('mock reply'));
  console.log('ok brain');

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
