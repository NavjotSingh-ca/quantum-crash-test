// Makes real, signed login passes (JWTs). No home-made crypto: Node's own ES256 and the noble ML-DSA library.
import crypto from 'node:crypto';
import { ml_dsa44, ml_dsa65, ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';
import { falcon512 } from '@noble/post-quantum/falcon.js';
const b64 = x => Buffer.from(x).toString('base64url');
const ec = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
const PQ = { 'ML-DSA-44': ml_dsa44, 'ML-DSA-65': ml_dsa65, 'ML-DSA-87': ml_dsa87, 'Falcon-512': falcon512 };
const keys = Object.fromEntries(Object.entries(PQ).map(([n, a]) => [n, a.keygen()]));
// 'ES256+pad' is today's ordinary pass stuffed with filler to the same length as a quantum-safe one (the control).
export const ALGS = ['ES256', ...Object.keys(PQ), 'ES256+pad3471', 'ES256+pad4656', 'ES256+pad6414'];
export function sign(alg, extra = {}) {
  const pad = +(alg.match(/pad(\d+)$/) || [])[1];
  if (pad) {
    let n = Math.floor((pad - sign('ES256', { ...extra, filler: '' }).length) * 3 / 4), t;
    const rnd = crypto.randomBytes(9000).toString('base64url');
    while ((t = sign('ES256', { ...extra, filler: rnd.slice(0, n) })).length < pad && n < 9000) n++;
    return t;
  }
  const now = Math.floor(Date.now() / 1000);
  const claims = { iss: 'https://login.example.com', sub: 'user_12345', aud: 'my-app', iat: now, exp: now + 3600, email: 'sam@example.com', name: 'Sam Example', ...extra };
  const input = `${b64(JSON.stringify({ alg, typ: 'JWT' }))}.${b64(JSON.stringify(claims))}`;
  const msg = Buffer.from(input);
  const sig = alg === 'ES256' ? crypto.sign('sha256', msg, { key: ec.privateKey, dsaEncoding: 'ieee-p1363' }) : PQ[alg].sign(msg, keys[alg].secretKey);
  return `${input}.${b64(sig)}`;
}
export function verify(token) {
  try {
    const [h, p, s] = token.split('.');
    const { alg } = JSON.parse(Buffer.from(h, 'base64url'));
    const msg = Buffer.from(`${h}.${p}`), sig = Buffer.from(s, 'base64url');
    const ok = alg === 'ES256' ? crypto.verify('sha256', msg, { key: ec.publicKey, dsaEncoding: 'ieee-p1363' }, sig) : PQ[alg].verify(sig, msg, keys[alg].publicKey);
    return ok ? JSON.parse(Buffer.from(p, 'base64url')) : null;
  } catch { return null; }
}
