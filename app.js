// A tiny app with a login, using default Express and Node settings.
import express from 'express';
import cookieParser from 'cookie-parser';
import { sign, verify, ALGS } from './tokens.js';

const COOKIE = { httpOnly: true, sameSite: 'lax', path: '/' };
const CHUNK = 3500; // small enough for one cookie (browsers stop at about 4,096)

const app = express();

// Only the kinds of signature in this test; anything else gets a plain answer instead of a crash.
app.use((req, res, next) => {
  const needsAlg = req.path === '/token' || req.path.startsWith('/login');
  if (needsAlg && !ALGS.includes(req.query.alg)) return res.status(400).send('Unknown alg. See /algs.');
  next();
});
app.use(cookieParser());

// Splits a token across name.0, name.1, ... (a common way around the cookie limit).
function setSplitCookie(res, name, token) {
  for (let i = 0; i * CHUNK < token.length; i++) {
    res.cookie(`${name}.${i}`, token.slice(i * CHUNK, (i + 1) * CHUNK), COOKIE);
  }
}

function getSplitCookie(req, name) {
  let token = '';
  for (let i = 0; req.cookies[`${name}.${i}`]; i++) token += req.cookies[`${name}.${i}`];
  return token;
}

// Used by the test runner to get the tokens it sends.
app.get('/algs', (req, res) => res.json(ALGS));
app.get('/token', (req, res) => res.json({ token: sign(req.query.alg) }));

// Three ways to log in.
app.get('/login', (req, res) => {
  res.cookie('session', sign(req.query.alg), COOKIE);
  res.send('login accepted');
});
app.get('/login-chunked', (req, res) => {
  setSplitCookie(res, 'session', sign(req.query.alg));
  res.send('login accepted');
});
app.get('/login-chunked-two', (req, res) => {
  setSplitCookie(res, 'session', sign(req.query.alg));
  setSplitCookie(res, 'idt', sign(req.query.alg, { typ: 'id' }));
  res.send('login accepted');
});

// The page you only see when logged in. The signature really is checked.
app.get('/me', (req, res) => {
  const bearer = (req.headers.authorization || '').replace(/^Bearer /, '');
  const token = bearer || req.query.t || req.cookies.session || getSplitCookie(req, 'session');
  const user = verify(token);
  if (user) res.send('LOGGED IN as ' + user.name);
  else res.status(401).send('NOT LOGGED IN');
});

app.listen(Number(process.env.PORT ?? 9000), '127.0.0.1');
