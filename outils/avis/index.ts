// Envoie une notification aux téléphones de la maison. Le texte arrive déjà chiffré avec la clé de la maison : cette fonction ne peut pas le lire.
// Elle ne fait confiance qu'au jeton de la maison, vérifié par la base. Norme : RFC 8291 (chiffrement), RFC 8292 (signature).
const U = Deno.env.get('SUPABASE_URL')!;
const S = (() => { try { return JSON.parse(Deno.env.get('SUPABASE_SECRET_KEYS')!)['default']; } catch { return null; } })() || Deno.env.get('SUPABASE_SERVICE_ROLE_KEY')!;
const H = { 'Access-Control-Allow-Origin': '*', 'Access-Control-Allow-Headers': 'apikey, content-type', 'Access-Control-Allow-Methods': 'GET, POST, OPTIONS' };
const PERMIS = /^(fcm\.googleapis\.com|jmt17\.google\.com|updates\.push\.services\.mozilla\.com|web\.push\.apple\.com|[a-z0-9-]+\.push\.apple\.com|[a-z0-9-]+\.notify\.windows\.com)$/;
const te = new TextEncoder(), C = crypto.subtle;
const b64 = (u: Uint8Array) => btoa(String.fromCharCode(...u)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=/g, '');
const de = (s: string) => Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/')), (c) => c.charCodeAt(0));
const colle = (...L: Uint8Array[]) => { const r = new Uint8Array(L.reduce((a, x) => a + x.length, 0)); let i = 0; for (const x of L) { r.set(x, i); i += x.length; } return r; };

async function rpc(f: string, o: unknown) {
  const r = await fetch(U + '/rest/v1/rpc/' + f, { method: 'POST', headers: { apikey: S, ...(S.startsWith('sb_') ? {} : { Authorization: 'Bearer ' + S }), 'Content-Type': 'application/json' }, body: JSON.stringify(o) });
  const t = await r.text(); let j = null; try { j = t ? JSON.parse(t) : null; } catch { /* */ }
  if (!r.ok) throw Object.assign(Error(j?.message || 'base ' + r.status), { status: r.status });
  return j;
}
let cles: { pub: string; k: CryptoKey } | null = null;
async function signe() {
  if (cles) return cles;
  let x = await rpc('avis_cles', { p_pub: null, p_priv: null });
  if (!x) {
    const p = await C.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']) as CryptoKeyPair;
    x = await rpc('avis_cles', { p_pub: b64(new Uint8Array(await C.exportKey('raw', p.publicKey))), p_priv: await C.exportKey('jwk', p.privateKey) });
  }
  return cles = { pub: x.pub, k: await C.importKey('jwk', x.priv, { name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign']) };
}
const hkdf = async (sel: Uint8Array, ikm: Uint8Array, info: Uint8Array, n: number) => new Uint8Array(await C.deriveBits({ name: 'HKDF', hash: 'SHA-256', salt: sel, info }, await C.importKey('raw', ikm, 'HKDF', false, ['deriveBits']), n * 8));
async function envoie(sub: { endpoint: string; p256dh: string; auth: string }, texte: string) {
  const u = new URL(sub.endpoint); if (u.protocol !== 'https:' || !PERMIS.test(u.hostname)) return 'refusé';
  const eux = de(sub.p256dh), auth = de(sub.auth), v = await signe();
  const p = await C.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits']) as CryptoKeyPair, moi = new Uint8Array(await C.exportKey('raw', p.publicKey));
  const secret = new Uint8Array(await C.deriveBits({ name: 'ECDH', public: await C.importKey('raw', eux, { name: 'ECDH', namedCurve: 'P-256' }, false, []) }, p.privateKey, 256));
  const ikm = await hkdf(auth, secret, colle(te.encode('WebPush: info\0'), eux, moi), 32), sel = crypto.getRandomValues(new Uint8Array(16));
  const cek = await hkdf(sel, ikm, te.encode('Content-Encoding: aes128gcm\0'), 16), nonce = await hkdf(sel, ikm, te.encode('Content-Encoding: nonce\0'), 12);
  const c = new Uint8Array(await C.encrypt({ name: 'AES-GCM', iv: nonce }, await C.importKey('raw', cek, 'AES-GCM', false, ['encrypt']), colle(te.encode(texte), new Uint8Array([2]))));
  const corps = colle(sel, new Uint8Array([0, 0, 16, 0, moi.length]), moi, c);
  const j = b64(te.encode(JSON.stringify({ typ: 'JWT', alg: 'ES256' }))) + '.' + b64(te.encode(JSON.stringify({ aud: u.origin, exp: Math.floor(Date.now() / 1000) + 43200, sub: 'https://emilien-rvr.github.io/bibitoss/' })));
  const sig = b64(new Uint8Array(await C.sign({ name: 'ECDSA', hash: 'SHA-256' }, v.k, te.encode(j))));
  const r = await fetch(sub.endpoint, { method: 'POST', headers: { TTL: '86400', Urgency: 'high', 'Content-Encoding': 'aes128gcm', 'Content-Type': 'application/octet-stream', Authorization: `vapid t=${j}.${sig}, k=${v.pub}` }, body: corps });
  await r.body?.cancel(); if (r.status === 404 || r.status === 410) await rpc('avis_perdu', { p_endpoint: sub.endpoint });
  return r.status;
}
const dis = (o: unknown, s = 200) => new Response(JSON.stringify(o), { status: s, headers: { ...H, 'Content-Type': 'application/json' } });

Deno.serve(async (q) => {
  if (q.method === 'OPTIONS') return new Response(null, { status: 204, headers: H });
  try {
    if (q.method === 'GET') return dis({ pub: (await signe()).pub });
    const t = await q.text(); if (t.length > 6000) return dis({ e: 'trop long' }, 400);
    const { jeton, pour, c } = JSON.parse(t);
    if (typeof jeton !== 'string' || typeof c !== 'string' || c.length > 2500 || !Array.isArray(pour) || !pour.length || pour.length > 10) return dis({ e: 'demande' }, 400);
    const L = await rpc('avis_prendre', { p_jeton: jeton, p_apps: pour.map(String) });
    const r = await Promise.all(L.map((s: { endpoint: string; p256dh: string; auth: string }) => envoie(s, c).catch(() => 'raté')));
    return dis({ r });
  } catch (e) { const s = (e as { status?: number }).status; return dis({ e: s === 403 ? 'refus' : 'souci' }, s === 403 ? 403 : 500); }
});
