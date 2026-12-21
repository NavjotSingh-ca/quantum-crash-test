// Makes and checks real signed login tokens (JWTs) for testing.
// No home-made cryptography: Node's own ES256, and the noble library for the post-quantum ones.
import crypto from 'node:crypto';
import { ml_dsa44, ml_dsa65, ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';
import { falcon512 } from '@noble/post-quantum/falcon.js';

const POST_QUANTUM = {
  'ML-DSA-44': ml_dsa44,
  'ML-DSA-65': ml_dsa65,
  'ML-DSA-87': ml_dsa87,
  'Falcon-512': falcon512,
};

// The control: today's ES256 token, padded to the same length as an ML-DSA one.
// If it fails in the same places, size is the cause and not the cryptography.
const PADDED = ['ES256+pad3471', 'ES256+pad4656', 'ES256+pad6414'];

export const ALGS = ['ES256', ...Object.keys(POST_QUANTUM), ...PADDED];

// Fresh keys every run, never saved.
const ecKeys = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
const pqKeys = Object.fromEntries(Object.entries(POST_QUANTUM).map(([name, alg]) => [name, alg.keygen()]));

const base64url = (data) => Buffer.from(data).toString('base64url');

export function sign(alg, extraClaims = {}) {
  const padTo = Number(alg.match(/pad(\d+)$/)?.[1] ?? 0);
  if (padTo) return signPadded(padTo, extraClaims);

  const now = Math.floor(Date.now() / 1000);
  const claims = {
    iss: 'https://login.example.com',
    sub: 'user_12345',
    aud: 'my-app',
    iat: now,
    exp: now + 3600,
    email: 'sam@example.com',
    name: 'Sam Example',
    ...extraClaims,
  };
  const body = `${base64url(JSON.stringify({ alg, typ: 'JWT' }))}.${base64url(JSON.stringify(claims))}`;
  const message = Buffer.from(body);
  const signature =
    alg === 'ES256'
      ? crypto.sign('sha256', message, { key: ecKeys.privateKey, dsaEncoding: 'ieee-p1363' })
      : POST_QUANTUM[alg].sign(message, pqKeys[alg].secretKey);
  return `${body}.${base64url(signature)}`;
}

function signPadded(length, extraClaims) {
  const filler = crypto.randomBytes(9000).toString('base64url');
  const withFiller = (n) => sign('ES256', { ...extraClaims, filler: filler.slice(0, n) });
  // Base64 turns 3 characters into 4, so start close and step up to the exact length.
  let n = Math.floor(((length - withFiller(0).length) * 3) / 4);
  while (withFiller(n).length < length) n++;
  return withFiller(n);
}

/** The claims if the signature is good, otherwise null. (Expiry is not checked: this is a size test.) */
export function verify(token) {
  try {
    const [header, payload, signature] = token.split('.');
    const { alg } = JSON.parse(Buffer.from(header, 'base64url'));
    const message = Buffer.from(`${header}.${payload}`);
    const sig = Buffer.from(signature, 'base64url');
    const good =
      alg === 'ES256'
        ? crypto.verify('sha256', message, { key: ecKeys.publicKey, dsaEncoding: 'ieee-p1363' }, sig)
        : POST_QUANTUM[alg].verify(sig, message, pqKeys[alg].publicKey);
    return good ? JSON.parse(Buffer.from(payload, 'base64url')) : null;
  } catch {
    return null;
  }
}
