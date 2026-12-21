import subprocess, os, time, http.client, json, tempfile, shutil, sys, textwrap
from urllib.parse import quote
from playwright.sync_api import sync_playwright
H='127.0.0.1'; W=tempfile.mkdtemp(prefix='qct'); os.chmod(W,0o755); procs=[]
def w(n,s): p=f'{W}/{n}'; open(p,'w').write(textwrap.dedent(s)); return p
def go(c,**k): p=subprocess.Popen(c,stdout=open(f'{W}/out.log','a'),stderr=subprocess.STDOUT,**k); procs.append(p); return p
NG='''
 daemon off; pid {W}/ng{port}.pid; error_log {W}/ng{port}.err; events {{}}
 http {{ access_log off; {extra} server {{ listen 127.0.0.1:{port}; location / {{ proxy_pass http://127.0.0.1:9000; }} }} }}'''
go(['node','app.js'],env={**os.environ,'PORT':'9000'})
go(['nginx','-c',w('ng.conf',NG.format(W=W,port=9001,extra=''))])
go(['nginx','-c',w('ngfix.conf',NG.format(W=W,port=9004,extra='proxy_buffer_size 32k; proxy_buffers 8 32k; proxy_busy_buffers_size 64k; large_client_header_buffers 4 32k;'))])
M='/usr/lib/apache2/modules'
go(['apache2','-DFOREGROUND','-f',w('ap.conf',f'''
 ServerRoot {W}
 ServerName localhost
 PidFile {W}/ap.pid
 ErrorLog {W}/ap.err
 Listen 127.0.0.1:9002
 LoadModule mpm_event_module {M}/mod_mpm_event.so
 LoadModule authz_core_module {M}/mod_authz_core.so
 LoadModule proxy_module {M}/mod_proxy.so
 LoadModule proxy_http_module {M}/mod_proxy_http.so
 User www-data
 Group www-data
 ProxyPass / http://127.0.0.1:9000/
''')])
go(['haproxy','-f',w('ha.cfg','''
defaults
  mode http
  timeout connect 5s
  timeout client 30s
  timeout server 30s
frontend f
  bind 127.0.0.1:9003
  default_backend b
backend b
  server s 127.0.0.1:9000
''')])
PORTS={'Node only':9000,'Nginx':9001,'Apache':9002,'HAProxy':9003,'Nginx (limits raised)':9004}
def get(port,path,hdr={}):
    c=http.client.HTTPConnection(H,port,timeout=10)
    try: c.request('GET',path,headers=hdr); r=c.getresponse(); return r.status,r.read().decode(errors='replace')
    except Exception as e: return type(e).__name__,''
    finally: c.close()
for p in PORTS.values():
    for _ in range(50):
        if get(p,'/algs')[0]==200: break
        time.sleep(.2)
    else: print(open(f'{W}/out.log').read()); sys.exit(f'port {p} not up')
R=[]
def rec(test,where,alg,ok,detail): R.append(dict(test=test,where=where,alg=alg,ok=bool(ok),detail=str(detail)[:140]))
try:
    algs=json.loads(get(9000,'/algs')[1]); T={a:json.loads(get(9000,f'/token?alg='+quote(a))[1])['token'] for a in algs}
    sizes={a:len(t) for a,t in T.items()}
    for a in algs:
        for n,p in PORTS.items():
            s,b=get(p,'/me',{'Authorization':'Bearer '+T[a]}); rec('header, 1 pass',n,a,'LOGGED IN as' in b,s)
            s,b=get(p,'/me',{'Authorization':'Bearer '+T[a],'Cookie':'a='+T[a]+'; b='+T[a]}); rec('header + 2 in cookie line',n,a,'LOGGED IN as' in b,s)
            s,b=get(p,'/me?t='+T[a]); rec('in link',n,a,'LOGGED IN as' in b,s)
    with sync_playwright() as pw:
        for bname,launch in (('Chromium',lambda:pw.chromium.launch()),):
            br=launch(); ver=br.version
            for a in algs:
                for n,p in PORTS.items():
                    for path,label in (('/login','browser login'),('/login-chunked','browser login, split cookie'),('/login-chunked-two','browser login, split, 2 passes')):
                        cx=br.new_context(); pg=cx.new_page()
                        r1=pg.goto(f'http://{H}:{p}{path}?alg={quote(a)}'); ck=len(cx.cookies())
                        r2=pg.goto(f'http://{H}:{p}/me'); t=pg.inner_text('body')
                        rec(label,n,a,'LOGGED IN as' in t,f'login {r1.status}, cookies kept {ck}, next page {r2.status}')
                        cx.close()
            br.close()
    # Postgres, stock settings
    B='/usr/lib/postgresql/16/bin'; D=f'{W}/pg'; os.mkdir(D); shutil.chown(D,'postgres','postgres')
    U=['runuser','-u','postgres','--']
    subprocess.run(U+[f'{B}/initdb','-D',D,'-A','trust'],check=True,capture_output=True,cwd='/')
    go(U+[f'{B}/postgres','-D',D,'-p','9005','-k',D,'-c','listen_addresses='],cwd='/')
    def sql(q): return subprocess.run(U+[f'{B}/psql','-h',D,'-p','9005','-v','ON_ERROR_STOP=1','-Atc',q],capture_output=True,text=True,cwd='/')
    for _ in range(50):
        if sql('select 1').returncode==0: break
        time.sleep(.2)
    for n,ddl in (('text','t text'),('text + unique index','t text unique'),('varchar(1000)','t varchar(1000)'),('text + index on hash','t text')):
        for a in algs:
            sql('drop table if exists s'); sql(f'create table s(id serial,{ddl})')
            if 'hash' in n: sql("create unique index on s (sha256(t::bytea))")
            r=sql(f"insert into s(t) values('{T[a]}')"); back=sql('select t from s').stdout.strip()==T[a]
            rec('database',n,a,r.returncode==0 and back,(r.stderr.strip().split('\n')[0] or 'saved'))
    ngerr=open(f'{W}/ng9001.err').read()
finally:
    for p in procs: p.terminate()
    time.sleep(.5)
json.dump(dict(sizes=sizes,chromium=ver,results=R),open('results.json','w'),indent=1)
print('sizes',sizes,'chromium',ver)
last=None
for t,wh in dict.fromkeys((r['test'],r['where']) for r in R):
    if t!=last: print('\n##',t); last=t
    rs=[r for r in R if (r['test'],r['where'])==(t,wh)]
    print(f'{wh:24}',' | '.join(('ok   ' if r['ok'] else 'FAIL ')+r['alg']+' '+r['detail'] for r in rs))
import re; print('\nnginx log kinds:',set(re.findall(r'\] \d+#\d+: \*\d+ ([^,]+?)(?: while|,)',ngerr)))
