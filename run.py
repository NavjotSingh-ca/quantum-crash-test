"""Sends a normal login token and several post-quantum ones through real servers,
a real browser and a real database, and records what breaks.

Run as root on a throwaway Ubuntu 24.04 machine. See README.md.
"""

import http.client
import json
import os
import shutil
import subprocess
import sys
import tempfile
import textwrap
import time
from urllib.parse import quote

from playwright.sync_api import sync_playwright

HOST = "127.0.0.1"
WORK = tempfile.mkdtemp(prefix="qct")
os.chmod(WORK, 0o755)

APP_PORT = 9000
SERVERS = {
    "Node only": APP_PORT,
    "Nginx": 9001,
    "Apache": 9002,
    "HAProxy": 9003,
    "Nginx (limits raised)": 9004,
}
POSTGRES_PORT = 9005
APACHE_MODULES = "/usr/lib/apache2/modules"
POSTGRES_BIN = "/usr/lib/postgresql/16/bin"
LOGGED_IN = "LOGGED IN as"

# The settings that fixed nginx in this experiment.
NGINX_RAISED = (
    "proxy_buffer_size 32k; proxy_buffers 8 32k; "
    "proxy_busy_buffers_size 64k; large_client_header_buffers 4 32k;"
)

processes = []
results = []


def write_config(name, text):
    path = f"{WORK}/{name}"
    with open(path, "w") as f:
        f.write(textwrap.dedent(text))
    return path


def start(command, **kwargs):
    log = open(f"{WORK}/out.log", "a")
    process = subprocess.Popen(command, stdout=log, stderr=subprocess.STDOUT, **kwargs)
    processes.append(process)


def nginx_config(port, extra=""):
    return f"""
    daemon off;
    pid {WORK}/nginx{port}.pid;
    error_log {WORK}/nginx{port}.err;
    events {{}}
    http {{
      access_log off;
      {extra}
      server {{
        listen {HOST}:{port};
        location / {{ proxy_pass http://{HOST}:{APP_PORT}; }}
      }}
    }}
    """


def start_servers():
    """Every proxy keeps its default limits, except the one marked 'limits raised'."""
    start(["node", "app.js"], env={**os.environ, "PORT": str(APP_PORT)})

    port = SERVERS["Nginx"]
    start(["nginx", "-c", write_config("nginx.conf", nginx_config(port))])
    port = SERVERS["Nginx (limits raised)"]
    start(["nginx", "-c", write_config("nginx-raised.conf", nginx_config(port, NGINX_RAISED))])

    apache = f"""
    ServerRoot {WORK}
    ServerName localhost
    PidFile {WORK}/apache.pid
    ErrorLog {WORK}/apache.err
    Listen {HOST}:{SERVERS["Apache"]}
    LoadModule mpm_event_module {APACHE_MODULES}/mod_mpm_event.so
    LoadModule authz_core_module {APACHE_MODULES}/mod_authz_core.so
    LoadModule proxy_module {APACHE_MODULES}/mod_proxy.so
    LoadModule proxy_http_module {APACHE_MODULES}/mod_proxy_http.so
    User www-data
    Group www-data
    ProxyPass / http://{HOST}:{APP_PORT}/
    """
    start(["apache2", "-DFOREGROUND", "-f", write_config("apache.conf", apache)])

    haproxy = f"""
    defaults
      mode http
      timeout connect 5s
      timeout client 30s
      timeout server 30s
    frontend web
      bind {HOST}:{SERVERS["HAProxy"]}
      default_backend app
    backend app
      server app {HOST}:{APP_PORT}
    """
    start(["haproxy", "-f", write_config("haproxy.cfg", haproxy)])

    for name, port in SERVERS.items():
        if not wait_until(lambda: get(port, "/algs")[0] == 200):
            sys.exit(f"{name} did not start. Log:\n" + open(f"{WORK}/out.log").read())


def wait_until(ready, tries=50):
    for _ in range(tries):
        if ready():
            return True
        time.sleep(0.2)
    return False


def get(port, path, headers=None):
    """Returns (status, body), or (error name, '') if the connection failed."""
    connection = http.client.HTTPConnection(HOST, port, timeout=10)
    try:
        connection.request("GET", path, headers=headers or {})
        response = connection.getresponse()
        return response.status, response.read().decode(errors="replace")
    except Exception as error:
        return type(error).__name__, ""
    finally:
        connection.close()


def record(test, where, alg, ok, detail):
    results.append(
        {"test": test, "where": where, "alg": alg, "ok": bool(ok), "detail": str(detail)[:140]}
    )


def test_requests(tokens):
    """Send each token directly: in a header, beside two cookies, and in a link."""
    for alg, token in tokens.items():
        bearer = {"Authorization": "Bearer " + token}
        two_cookies = {**bearer, "Cookie": f"a={token}; b={token}"}
        for server, port in SERVERS.items():
            for test, path, headers in (
                ("header, 1 pass", "/me", bearer),
                ("header + 2 in cookie line", "/me", two_cookies),
                ("in link", "/me?t=" + token, {}),
            ):
                status, body = get(port, path, headers)
                record(test, server, alg, LOGGED_IN in body, status)


def test_browser(algs):
    """Log in with a real browser, then open the next page. Returns the browser version."""
    with sync_playwright() as playwright:
        browser = playwright.chromium.launch()
        for alg in algs:
            for server, port in SERVERS.items():
                for path, test in (
                    ("/login", "browser login"),
                    ("/login-chunked", "browser login, split cookie"),
                    ("/login-chunked-two", "browser login, split, 2 passes"),
                ):
                    context = browser.new_context()
                    page = context.new_page()
                    login = page.goto(f"http://{HOST}:{port}{path}?alg={quote(alg)}")
                    kept = len(context.cookies())
                    after = page.goto(f"http://{HOST}:{port}/me")
                    detail = f"login {login.status}, cookies kept {kept}, next page {after.status}"
                    record(test, server, alg, LOGGED_IN in page.inner_text("body"), detail)
                    context.close()
        version = browser.version
        browser.close()
        return version


def test_database(tokens):
    """Save each token in four common kinds of Postgres column and read it back."""
    data = f"{WORK}/pg"
    os.mkdir(data)
    shutil.chown(data, "postgres", "postgres")
    as_postgres = ["runuser", "-u", "postgres", "--"]
    subprocess.run(
        as_postgres + [f"{POSTGRES_BIN}/initdb", "-D", data, "-A", "trust"],
        check=True,
        capture_output=True,
        cwd="/",
    )
    server = [f"{POSTGRES_BIN}/postgres", "-D", data, "-p", str(POSTGRES_PORT), "-k", data]
    start(as_postgres + server + ["-c", "listen_addresses="], cwd="/")

    def sql(query):
        client = [f"{POSTGRES_BIN}/psql", "-h", data, "-p", str(POSTGRES_PORT)]
        options = ["-v", "ON_ERROR_STOP=1", "-Atc", query]
        return subprocess.run(
            as_postgres + client + options, capture_output=True, text=True, cwd="/"
        )

    if not wait_until(lambda: sql("select 1").returncode == 0):
        sys.exit("Postgres did not start.")

    for name, column, index in (
        ("text", "t text", None),
        ("text + unique index", "t text unique", None),
        ("varchar(1000)", "t varchar(1000)", None),
        ("text + index on hash", "t text", "create unique index on s (sha256(t::bytea))"),
    ):
        for alg, token in tokens.items():
            sql("drop table if exists s")
            sql(f"create table s (id serial, {column})")
            if index:
                sql(index)
            saved = sql(f"insert into s (t) values ('{token}')")
            same = sql("select t from s").stdout.strip() == token
            error = saved.stderr.strip().split("\n")[0]
            record("database", name, alg, saved.returncode == 0 and same, error or "saved")


def print_results():
    for test, where in dict.fromkeys((r["test"], r["where"]) for r in results):
        print(f"\n{test} / {where}")
        for r in results:
            if (r["test"], r["where"]) == (test, where):
                print(f"  {'ok  ' if r['ok'] else 'FAIL'} {r['alg']:<14} {r['detail']}")


def compare_with_published():
    """Say where this run differs from results.json, and leave the file as it is."""
    with open("results.json") as f:
        published = {(r["test"], r["where"], r["alg"]): r["ok"] for r in json.load(f)["results"]}
    now = {(r["test"], r["where"], r["alg"]): r["ok"] for r in results}
    different = [key for key in published | now if published.get(key) != now.get(key)]
    for key in different:
        print("DIFFERENT", *key, "published:", published.get(key), "now:", now.get(key))
    print(f"{len(now) - len(different)} of {len(published)} checks gave the published result.")
    if different:
        sys.exit(1)


def main():
    try:
        start_servers()
        algs = json.loads(get(APP_PORT, "/algs")[1])
        tokens = {
            alg: json.loads(get(APP_PORT, "/token?alg=" + quote(alg))[1])["token"] for alg in algs
        }
        test_requests(tokens)
        chromium = test_browser(algs)
        test_database(tokens)
    finally:
        for process in processes:
            process.terminate()

    sizes = {alg: len(token) for alg, token in tokens.items()}
    if "--check" in sys.argv:
        compare_with_published()
        return
    with open("results.json", "w") as f:
        json.dump({"sizes": sizes, "chromium": chromium, "results": results}, f, indent=1)
        f.write("\n")
    print_results()
    print(f"\nToken lengths: {sizes}\nChromium {chromium}. Full results are in results.json.")


if __name__ == "__main__":
    main()
