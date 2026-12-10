"""GVA website starter. Python 3.10+, standard library only."""
import argparse, base64, binascii, hashlib, hmac, json, mimetypes, os, re, secrets, sqlite3, time, uuid, getpass
from datetime import date
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit, quote
from http.cookies import SimpleCookie

ROOT=Path(__file__).resolve().parent
DATA=Path(os.getenv('GVA_DATA_DIR',str(ROOT/'data'))).resolve()
DB=DATA/'gva.sqlite3'; UP=DATA/'uploads'; MAX_FILE=10*1024*1024; MAX_BODY=15*1024*1024
SECURE=os.getenv('GVA_SECURE_COOKIE')=='1'; ORIGIN=os.getenv('GVA_ORIGIN','')
IMAGE_TYPES={'.jpg':'image/jpeg','.jpeg':'image/jpeg','.png':'image/png','.webp':'image/webp','.gif':'image/gif'}
FILE_TYPES={'.pdf','.docx','.xlsx','.pptx','.txt','.csv','.zip','.jpg','.jpeg','.png'}

def db():
    c=sqlite3.connect(DB,timeout=10); c.row_factory=sqlite3.Row; return c

def init():
    DATA.mkdir(mode=0o700,parents=True,exist_ok=True); UP.mkdir(mode=0o700,exist_ok=True)
    with db() as c:
        c.executescript('''CREATE TABLE IF NOT EXISTS users(id TEXT PRIMARY KEY,name TEXT NOT NULL,email TEXT UNIQUE NOT NULL,password TEXT NOT NULL,role TEXT NOT NULL CHECK(role IN ('member','admin')));
        CREATE TABLE IF NOT EXISTS sessions(token TEXT PRIMARY KEY,user_id TEXT NOT NULL,expires INTEGER NOT NULL);
        CREATE TABLE IF NOT EXISTS content(id TEXT PRIMARY KEY,kind TEXT NOT NULL,title TEXT NOT NULL,description TEXT NOT NULL,category TEXT DEFAULT '',date TEXT DEFAULT '',location TEXT DEFAULT '',filename TEXT DEFAULT '',stored TEXT DEFAULT '',mime TEXT DEFAULT '',size INTEGER DEFAULT 0,created INTEGER NOT NULL);
        CREATE TABLE IF NOT EXISTS attempts(key TEXT PRIMARY KEY,count INTEGER NOT NULL,until INTEGER NOT NULL);''')

def password_hash(password):
    salt=secrets.token_hex(16); return salt+':'+hashlib.pbkdf2_hmac('sha256',password.encode(),bytes.fromhex(salt),600000).hex()
def verify(password,encoded):
    salt,expected=encoded.split(':'); actual=hashlib.pbkdf2_hmac('sha256',password.encode(),bytes.fromhex(salt),600000).hex(); return hmac.compare_digest(expected,actual)
def digest(s):return hashlib.sha256(s.encode()).hexdigest()
def valid_email(s):return len(s)<=254 and bool(re.fullmatch(r'[^\s@]+@[^\s@]+\.[^\s@]+',s))
def validate_user(name,email,password):
    if not name or len(name)>100:raise ValueError('Enter a valid name (1–100 characters).')
    if not valid_email(email):raise ValueError('Enter a valid email address.')
    if not 12<=len(password)<=128:raise ValueError('Password must be 12–128 characters.')
def public_user(u):return {k:u[k] for k in ('id','name','email','role')}
def content_list(c,kind):
    order="CASE WHEN date='' THEN 1 ELSE 0 END,date ASC,created DESC" if kind=='activity' else 'created DESC'
    return [{k:r[k] for k in ('id','title','description','category','date','location','filename','size')} for r in c.execute(f'SELECT * FROM content WHERE kind=? ORDER BY {order}',(kind,))]
def clean(data,k,maxlen,required=False):
    v=data.get(k,'');
    if not isinstance(v,str):raise ValueError('Invalid '+k)
    v=v.strip()
    if len(v)>maxlen or (required and not v):raise ValueError(f'Invalid {k} (maximum {maxlen} characters).')
    return v

def image_valid(ext,b):
    return ((ext in ('.jpg','.jpeg') and b.startswith(b'\xff\xd8\xff')) or (ext=='.png' and b.startswith(b'\x89PNG\r\n\x1a\n')) or (ext=='.gif' and b.startswith((b'GIF87a',b'GIF89a'))) or (ext=='.webp' and b[:4]==b'RIFF' and b[8:12]==b'WEBP'))

class Handler(BaseHTTPRequestHandler):
    server_version='GVA/1.0'
    def headers_common(self):
        self.send_header('X-Content-Type-Options','nosniff'); self.send_header('Referrer-Policy','same-origin'); self.send_header('X-Frame-Options','DENY'); self.send_header('Content-Security-Policy',"default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; script-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
    def respond(self,code,body,mime='application/json; charset=utf-8',extra=None):
        self.send_response(code); self.headers_common(); self.send_header('Content-Type',mime); self.send_header('Content-Length',str(len(body))); self.send_header('Cache-Control','no-store')
        for k,v in (extra or {}).items():self.send_header(k,v)
        self.end_headers(); self.wfile.write(body)
    def json(self,code,obj,extra=None):self.respond(code,json.dumps(obj,ensure_ascii=False).encode(),extra=extra)
    def token(self):
        try:
            cookie=SimpleCookie();cookie.load(self.headers.get('Cookie','')); return cookie['gva_session'].value if 'gva_session' in cookie else ''
        except Exception:return ''
    def user(self,c):
        token=self.token();return c.execute('SELECT u.* FROM users u JOIN sessions s ON u.id=s.user_id WHERE s.token=? AND s.expires>?',(digest(token),int(time.time()))).fetchone() if token else None
    def cookie(self,token,age=86400):return 'gva_session='+token+'; Path=/; HttpOnly; SameSite=Strict; Max-Age='+str(age)+('; Secure' if SECURE else '')
    def new_session(self,c,u):
        t=secrets.token_urlsafe(32);c.execute('DELETE FROM sessions WHERE expires<=? OR token=?',(int(time.time()),digest(self.token())));c.execute('INSERT INTO sessions VALUES (?,?,?)',(digest(t),u['id'],int(time.time())+86400));return t
    def limit(self,c,key,maximum,seconds):
        now=int(time.time()); r=c.execute('SELECT * FROM attempts WHERE key=?',(key,)).fetchone();n=r['count'] if r and r['until']>now else 0
        if n>=maximum:return False
        c.execute('INSERT OR REPLACE INTO attempts VALUES (?,?,?)',(key,n+1,r['until'] if n else now+seconds)); c.execute('DELETE FROM attempts WHERE until<=?',(now,));return True
    def do_GET(self):
        path=urlsplit(self.path).path
        try:
            if path in ('/api/public','/api/admin'):
                with db() as c:
                    u=self.user(c); result={k:content_list(c,v) for k,v in [('activities','activity'),('gallery','gallery'),('downloads','download')]}
                    if path=='/api/admin':
                        if not u or u['role']!='admin':return self.json(403,{'error':'Administrator access required.'})
                        result['members']=[public_user(x) for x in c.execute('SELECT * FROM users ORDER BY name')]
                    else:result['user']=public_user(u) if u else None
                return self.json(200,result)
            if path.startswith(('/media/','/download/')):
                mode,ident=path.strip('/').split('/',1)
                with db() as c:r=c.execute('SELECT * FROM content WHERE id=? AND kind=?',(ident,'gallery' if mode=='media' else 'download')).fetchone()
                if not r or not r['stored']:return self.json(404,{'error':'File not found.'})
                f=UP/r['stored'];
                if not f.is_file():return self.json(404,{'error':'File not found.'})
                extra={'Content-Disposition':"attachment; filename*=UTF-8''"+quote(r['filename'])} if mode=='download' else None
                return self.respond(200,f.read_bytes(),r['mime'] if mode=='media' else 'application/octet-stream',extra)
            if path=='/':f=ROOT/'index.html'
            elif re.fullmatch(r'/assets/[A-Za-z0-9_.-]+',path):f=ROOT/path.lstrip('/')
            else:return self.json(404,{'error':'Not found.'})
            if not f.is_file():return self.json(404,{'error':'Not found.'})
            return self.respond(200,f.read_bytes(),mimetypes.guess_type(f)[0] or 'application/octet-stream')
        except (OSError,sqlite3.Error):return self.json(500,{'error':'Server error.'})
    def do_POST(self):
        path=urlsplit(self.path).path
        try:
            origin=self.headers.get('Origin'); allowed=ORIGIN or ('https://' if SECURE else 'http://')+self.headers.get('Host','')
            if origin and origin!=allowed:return self.json(403,{'error':'Invalid request origin.'})
            if self.headers.get_content_type()!='application/json':return self.json(415,{'error':'JSON required.'})
            n=int(self.headers.get('Content-Length','0'))
            if not 0<n<=MAX_BODY:return self.json(413,{'error':'Request too large or empty.'})
            data=json.loads(self.rfile.read(n));
            if not isinstance(data,dict):raise ValueError('Invalid request.')
            with db() as c:
                if path in ('/api/register','/api/login'):
                    ip=self.client_address[0]; email=clean(data,'email',254,True).lower(); pw=data.get('password','')
                    if not isinstance(pw,str) or len(pw)>128:raise ValueError('Invalid password.')
                    if not self.limit(c,path+':'+ip,20,900):return self.json(429,{'error':'Too many attempts. Try again later.'})
                    if path=='/api/register':
                        name=clean(data,'name',100,True);validate_user(name,email,pw)
                        if c.execute('SELECT 1 FROM users WHERE email=?',(email,)).fetchone():return self.json(409,{'error':'This email is already registered.'})
                        uid=uuid.uuid4().hex;c.execute('INSERT INTO users VALUES (?,?,?,?,?)',(uid,name,email,password_hash(pw),'member'));u=c.execute('SELECT * FROM users WHERE id=?',(uid,)).fetchone()
                    else:
                        u=c.execute('SELECT * FROM users WHERE email=?',(email,)).fetchone();
                        if not u or not verify(pw,u['password']) or (data.get('admin') and u['role']!='admin'):return self.json(401,{'error':'Invalid credentials or account permissions.'})
                    token=self.new_session(c,u);c.commit();return self.json(200,{'user':public_user(u)},{'Set-Cookie':self.cookie(token)})
                if path=='/api/logout':
                    c.execute('DELETE FROM sessions WHERE token=?',(digest(self.token()),));c.commit();return self.json(200,{'ok':True},{'Set-Cookie':self.cookie('',0)})
                match=re.fullmatch(r'/api/admin/(activity|gallery|download)/(save|delete)',path)
                if not match:return self.json(404,{'error':'Not found.'})
                u=self.user(c)
                if not u or u['role']!='admin':return self.json(403,{'error':'Administrator access required.'})
                kind,action=match.groups(); ident=clean(data,'id',64); old=c.execute('SELECT * FROM content WHERE id=? AND kind=?',(ident,kind)).fetchone() if ident else None
                if ident and not old:return self.json(404,{'error':'Item not found.'})
                if action=='delete':
                    if not old:raise ValueError('Missing item.')
                    c.execute('DELETE FROM content WHERE id=?',(ident,));c.commit();
                    if old['stored']:(UP/old['stored']).unlink(missing_ok=True)
                    return self.json(200,{'ok':True})
                title=clean(data,'title',150,True);desc=clean(data,'description',10000,True);category=dt=location=filename=stored=mime='';size=0
                if kind=='activity':
                    category=clean(data,'category',30,True);dt=clean(data,'date',10);location=clean(data,'location',150)
                    if category not in ('Competition','Training','Announcement'):raise ValueError('Invalid activity category.')
                    if dt:date.fromisoformat(dt)
                elif 'content' in data:
                    filename=clean(data,'filename',200,True); filename=Path(filename.replace('\\','/')).name;ext=Path(filename).suffix.lower(); raw=base64.b64decode(data['content'],validate=True)
                    if not 0<len(raw)<=MAX_FILE:raise ValueError('File must be 1 byte to 10 MB.')
                    if kind=='gallery':
                        if ext not in IMAGE_TYPES or not image_valid(ext,raw):raise ValueError('Invalid or unsupported image.')
                        mime=IMAGE_TYPES[ext]
                    else:
                        if ext not in FILE_TYPES:raise ValueError('Unsupported file type.')
                        mime='application/octet-stream'
                    stored=uuid.uuid4().hex+ext;size=len(raw);(UP/stored).write_bytes(raw)
                elif old:filename,stored,mime,size=(old[k] for k in ('filename','stored','mime','size'))
                else:raise ValueError('A file is required.')
                ident=ident or uuid.uuid4().hex
                try:
                    c.execute('INSERT OR REPLACE INTO content VALUES (?,?,?,?,?,?,?,?,?,?,?,?)',(ident,kind,title,desc,category,dt,location,filename,stored,mime,size,old['created'] if old else int(time.time())));c.commit()
                except Exception:
                    if stored and (not old or stored!=old['stored']):(UP/stored).unlink(missing_ok=True)
                    raise
                if old and old['stored'] and old['stored']!=stored:(UP/old['stored']).unlink(missing_ok=True)
                return self.json(200,{'ok':True,'id':ident})
        except (ValueError,TypeError,binascii.Error) as e:return self.json(400,{'error':str(e) or 'Invalid request.'})
        except (OSError,sqlite3.Error):return self.json(500,{'error':'Server error.'})

def main():
    p=argparse.ArgumentParser();sub=p.add_subparsers(dest='command');serve=sub.add_parser('serve');serve.add_argument('--host',default='127.0.0.1');serve.add_argument('--port',type=int,default=8000);admin=sub.add_parser('create-admin');admin.add_argument('--email',required=True);admin.add_argument('--name',default='GVA Administrator');args=p.parse_args();init()
    if args.command=='create-admin':
        email=args.email.strip().lower();pw=getpass.getpass('Admin password (12+ characters): ');confirm=getpass.getpass('Confirm password: ')
        if pw!=confirm:raise SystemExit('Passwords do not match.')
        validate_user(args.name,email,pw)
        with db() as c:
            if c.execute('SELECT 1 FROM users WHERE email=?',(email,)).fetchone():raise SystemExit('Email already exists. No changes made.')
            c.execute('INSERT INTO users VALUES (?,?,?,?,?)',(uuid.uuid4().hex,args.name,email,password_hash(pw),'admin'))
        print('Administrator created.');return
    host=getattr(args,'host','127.0.0.1');port=getattr(args,'port',8000);print(f'GVA website: http://{host}:{port}');ThreadingHTTPServer((host,port),Handler).serve_forever()
if __name__=='__main__':main()
