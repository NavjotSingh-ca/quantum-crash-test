# Quantum Crash Test

What breaks when a login token (JWT) gets a post-quantum signature? A small, finished experiment, not a maintained tool.

**Main finding:** splitting a large token across several cookies gets past the browser's cookie limit, but login still fails with a 502 behind nginx's default settings. The login *response* is bigger than `proxy_buffer_size`.

![Real browser screenshots](crash-test-result.png)

## Results

Each token went through 34 checks. "Split" means the token was cut into 3,500-character cookies.

| | ES256 (today) | ML-DSA-44 | ML-DSA-65 | ML-DSA-87 |
|---|---|---|---|---|
| Token length | 324 | 3,471 | 4,656 | 6,414 |
| Checks failed | 0 | 3 | 12 | 15 |
| One cookie, no proxy | works | works | dropped by browser | dropped by browser |
| Split, no proxy | works | works | works | works |
| Split, nginx defaults | works | works | **502** | **502** |
| Split, nginx limits raised | works | works | works | works |
| Postgres `text` + unique index | works | refused | refused | refused |

An ES256 token padded to the same length failed in exactly the same places, so size is the cause, not the cryptography. Falcon-512 (1,120 characters) failed only the `varchar(1000)` check.

nginx settings that fixed it here:

```nginx
proxy_buffer_size 32k;
proxy_buffers 8 32k;
proxy_busy_buffers_size 64k;
large_client_header_buffers 4 32k;
```

For the database, a unique index on `sha256(token::bytea)` worked.

## Limits

- One machine, one version of each: nginx 1.24.0, Apache 2.4.58, HAProxy 2.8.30, Node 22, Postgres 16, Chromium 158.
- Other browsers, HTTP/2, CDNs and cloud gateways were not tested.
- nginx's default `proxy_buffer_size` is 4k or 8k depending on the platform. It was 4k here.
- Only apps that put signed tokens in cookies, headers or databases are affected. Short random session IDs are not.
- Built with Claude (AI). Not reviewed by a security professional.

## Run it

Use a throwaway Ubuntu 24.04 machine or container, as root. It starts local servers on ports 9000-9005.

```sh
apt-get install -y nginx apache2 haproxy postgresql
npm install
pip install playwright && playwright install chromium
python3 run.py
```

Results are written to `results.json`. The keys are generated fresh each run and are for testing only.

## Related work

Others covered much of this ground first: [pqc-bloat-lab](https://github.com/Kancess/pqc-bloat-lab), [pq-sizes](https://github.com/deavgprime/pq-sizes), [ml-dsa-4kb-cookie-crash](https://github.com/Ciphermap-io/ml-dsa-4kb-cookie-crash).

MIT licensed.
