# Quantum Crash Test

**What breaks when website logins become quantum-safe?** A small, finished experiment with real servers, a real browser and a real database.

![A normal login works. A quantum-safe one crashes behind nginx, or is dropped by the browser.](crash-test-result.png)

## In plain English

When you log in, a site gives your browser a digital pass so it remembers you. Many of these passes carry a signature that a future quantum computer could forge. The replacement signatures are much bigger: here, the pass grew from 324 characters to 4,656.

Browsers and servers have size limits, and the bigger pass runs into them.

## What I found

1. **The browser throws the pass away.** Login says OK, but you aren't logged in.
2. **The usual workaround can still crash.** Splitting the pass across several cookies gets past the browser, but nginx's default settings then answer the login with a 502 error. The login *response* is bigger than `proxy_buffer_size`. I didn't see this case covered in the related projects listed below.
3. **The database can refuse it.** A Postgres unique index on the token fails.

| | ES256 (today) | ML-DSA-44 | ML-DSA-65 | ML-DSA-87 |
|---|---|---|---|---|
| Token length | 324 | 3,471 | 4,656 | 6,414 |
| One cookie, no proxy | works | works | **dropped** | **dropped** |
| Split cookie, no proxy | works | works | works | works |
| Split cookie, nginx defaults | works | works | **502** | **502** |
| Split cookie, nginx limits raised | works | works | works | works |
| Postgres `text` + unique index | works | **refused** | **refused** | **refused** |
| All checks failed (of 34) | 0 | 3 | 12 | 15 |

**Is size really the cause?** Yes. An ordinary ES256 token padded to the same length failed in exactly the same places. Falcon-512, a post-quantum signature with a much smaller token (about 1,120 characters), failed only one check: a `varchar(1000)` column.

## What fixed it here

For nginx:

```nginx
proxy_buffer_size 32k;
proxy_buffers 8 32k;
proxy_busy_buffers_size 64k;
large_client_header_buffers 4 32k;
```

- **Browser:** split the token across cookies, or keep a short random session ID in the cookie and the token on the server. (I tested only the first.)
- **Postgres:** put the unique index on `sha256(token::bytea)` instead of the token.

## Does this affect me?

Only if your app puts *signed* tokens (JWTs) in cookies, headers or a database, and you plan to move them to ML-DSA. Short random session IDs are not affected.

## Run it yourself

Use a throwaway Ubuntu 24.04 machine or container, as root, with Node 22 and Python 3. It starts local servers on ports 9000 to 9005.

```sh
apt-get install -y nginx apache2 haproxy postgresql
npm ci
pip install playwright && playwright install --with-deps chromium
python3 run.py
```

`python3 run.py --check` compares your run with `results.json` instead of replacing it. GitHub does the same on a fresh machine after every change: [see the runs](https://github.com/NavjotSingh-ca/quantum-crash-test/actions).

| File | What it does |
|---|---|
| `tokens.js` | Makes and checks the signed tokens |
| `app.js` | A tiny app with a login |
| `run.py` | Starts everything, runs the checks, writes `results.json` |
| `results.json` | Every result behind the table above |

## Limits

- One machine and one version of each: nginx 1.24.0, Apache 2.4.58, HAProxy 2.8.30, Node 22, Postgres 16, Chromium 158.
- Other browsers, HTTP/2, CDNs and cloud gateways were not tested.
- nginx's default `proxy_buffer_size` is 4k or 8k depending on the platform. It was 4k here.
- Built with Claude (AI). Not reviewed by a security professional.
- This is a finished experiment, so don't expect updates.

## Related projects

Others covered much of this ground first: [pqc-bloat-lab](https://github.com/Kancess/pqc-bloat-lab), [pq-sizes](https://github.com/deavgprime/pq-sizes) and [ml-dsa-4kb-cookie-crash](https://github.com/Ciphermap-io/ml-dsa-4kb-cookie-crash).

## License

[MIT](LICENSE)
