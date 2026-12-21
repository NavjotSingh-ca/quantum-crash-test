// A tiny app with a login. Default Express/Node settings.
import express from 'express';
import cookieParser from 'cookie-parser';
import { sign, verify, ALGS } from './tokens.js';
const app = express(); app.use(cookieParser());
const opt = { httpOnly: true, sameSite: 'lax', path: '/' };
const CH = 3500;
const setChunked = (res, name, t) => { for (let i = 0; i * CH < t.length; i++) res.cookie(`${name}.${i}`, t.slice(i * CH, (i + 1) * CH), opt); };
const getChunked = (req, name) => { let s = ''; for (let i = 0; req.cookies[`${name}.${i}`]; i++) s += req.cookies[`${name}.${i}`]; return s; };
app.get('/token', (q, r) => r.json({ token: sign(q.query.alg) }));
app.get('/algs', (q, r) => r.json(ALGS));
app.get('/login', (q, r) => { r.cookie('session', sign(q.query.alg), opt); r.send('login accepted'); });
app.get('/login-chunked', (q, r) => { setChunked(r, 'session', sign(q.query.alg)); r.send('login accepted'); });
app.get('/login-chunked-two', (q, r) => { setChunked(r, 'session', sign(q.query.alg)); setChunked(r, 'idt', sign(q.query.alg, { typ: 'id' })); r.send('login accepted'); });
app.get('/me', (q, r) => {
  const bearer = (q.headers.authorization || '').replace(/^Bearer /, '');
  const u = verify(bearer || q.query.t || q.cookies.session || getChunked(q, 'session'));
  u ? r.send('LOGGED IN as ' + u.name) : r.status(401).send('NOT LOGGED IN');
});
app.listen(+process.env.PORT, '127.0.0.1', () => console.log('up'));
