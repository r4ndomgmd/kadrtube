from http.server import ThreadingHTTPServer, SimpleHTTPRequestHandler
from pathlib import Path
import socket, sqlite3, json, secrets, hashlib, hmac, webbrowser, urllib.parse
import os
import io
import cloudinary
import cloudinary.uploader

cloudinary.config(

    cloud.name=os.environ.get("CLOUDINARY_CLOUD_NAME"), 

    api_key=os.environ.get("CLOUDINARY_API_KEY"),

    api_secret=os.environ.get("CLOUDINARY_API_SECRET")
)

root = Path(__file__).resolve().parent
PORT = 8000
DB_PATH = root / 'kadr_accounts.sqlite3'
sessions = {}

def account_db():
    con = sqlite3.connect(DB_PATH)
    con.execute("CREATE TABLE IF NOT EXISTS videos (id INTEGER PRIMARY KEY AUTOINCREMENT, title TEXT NOT NULL, description TEXT, author TEXT NOT NULL, filename TEXT NOT NULL, views INTEGER NOT NULL DEFAULT 0, created_at TEXT DEFAULT CURRENT_TIMESTAMP, is_short INTEGER NOT NULL DEFAULT 0)")
    columns={row[1] for row in con.execute('PRAGMA table_info(videos)')}
    if 'is_short' not in columns: con.execute('ALTER TABLE videos ADD COLUMN is_short INTEGER NOT NULL DEFAULT 0')
    con.execute("CREATE TABLE IF NOT EXISTS sessions (token_hash TEXT PRIMARY KEY, username TEXT NOT NULL, created_at TEXT DEFAULT CURRENT_TIMESTAMP, FOREIGN KEY(username) REFERENCES accounts(username))")
    con.execute("CREATE TABLE IF NOT EXISTS posts (id INTEGER PRIMARY KEY AUTOINCREMENT, author TEXT NOT NULL, body TEXT NOT NULL, options TEXT NOT NULL DEFAULT '[]', votes TEXT NOT NULL DEFAULT '{}', created_at TEXT DEFAULT CURRENT_TIMESTAMP)")
    con.execute("CREATE TABLE IF NOT EXISTS accounts (username TEXT PRIMARY KEY COLLATE NOCASE, display_name TEXT NOT NULL, salt BLOB NOT NULL, password_hash BLOB NOT NULL, created_at TEXT DEFAULT CURRENT_TIMESTAMP, about TEXT NOT NULL DEFAULT '', avatar TEXT NOT NULL DEFAULT '')")
    cols={x[1] for x in con.execute('PRAGMA table_info(accounts)')}
    if 'about' not in cols:con.execute("ALTER TABLE accounts ADD COLUMN about TEXT NOT NULL DEFAULT ''")
    if 'avatar' not in cols:con.execute("ALTER TABLE accounts ADD COLUMN avatar TEXT NOT NULL DEFAULT ''")
    con.commit()
    return con

def lookup_session(token):
    if not token:return None
    if token in sessions:return sessions[token]
    digest=hashlib.sha256(token.encode('utf-8')).hexdigest()
    con=account_db();row=con.execute('SELECT username FROM sessions WHERE token_hash=?',(digest,)).fetchone();con.close()
    return row[0] if row else None

def issue_session(username):
    token=secrets.token_urlsafe(32);digest=hashlib.sha256(token.encode('utf-8')).hexdigest()
    con=account_db();con.execute('INSERT INTO sessions(token_hash,username) VALUES(?,?)',(digest,username));con.commit();con.close();sessions[token]=username
    return token

def password_hash(password, salt):
    return hashlib.pbkdf2_hmac('sha256', password.encode('utf-8'), salt, 310000)

class Handler(SimpleHTTPRequestHandler):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, directory=str(root), **kwargs)

    def reply(self, status, data):
        body = json.dumps(data, ensure_ascii=False).encode('utf-8')
        self.send_response(status)
        self.send_header('Content-Type', 'application/json; charset=utf-8')
        self.send_header('Content-Length', str(len(body)))
        self.send_header('Access-Control-Allow-Origin', '*')
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        if self.path == '/api/videos':
            token=self.headers.get('Authorization','').removeprefix('Bearer '); author=lookup_session(token)
            if not author:return self.reply(401, {'error':'Войди, чтобы опубликовать видео.'})
            try:
                size=int(self.headers.get('Content-Length',0))
                if size<1 or size>536870912:return self.reply(413, {'error':'Размер видео должен быть до 512 МБ.'})
                title=urllib.parse.unquote(self.headers.get('X-Video-Title','')).strip();desc=urllib.parse.unquote(self.headers.get('X-Video-Description',''));is_short=1 if self.headers.get('X-Video-Short')=='1' else 0
                if not title:return self.reply(400, {'error':'Добавь название ролика.'})
                ext=self.headers.get('X-Video-Extension','.mp4').lower();ext=ext if ext in ('.mp4','.webm','.mov','.m4v','.ogv') else '.mp4'
                media=root/'uploads';media.mkdir(exist_ok=True);data=self.rfile.read(size)
                con=account_db();cur=con.execute('INSERT INTO videos(title,description,author,filename,is_short) VALUES(?,?,?,?,?)',(title,desc,author,'',is_short));vid=cur.lastrowid;filename=str(vid)+ext;(media/filename).write_bytes(data);con.execute('UPDATE videos SET filename=? WHERE id=?',(filename,vid));con.commit();con.close()
                return self.reply(201, {'id':vid,'title':title,'desc':desc,'author':author,'url':'/media/'+str(vid),'views':0,'isShort':bool(is_short)})
            except Exception as exc:return self.reply(500, {'error':'Не удалось сохранить видео: '+str(exc)})
        if self.path == '/api/profile':
            token=self.headers.get('Authorization','').removeprefix('Bearer ');user=lookup_session(token)
            if not user:return self.reply(401,{'error':'Войди в аккаунт.'})
            try:
                data=json.loads(self.rfile.read(int(self.headers.get('Content-Length',0))));display=str(data.get('displayName','')).strip();about=str(data.get('about','')).strip()[:500];avatar=data.get('avatar','')
                if len(display)<2 or len(display)>30:return self.reply(400,{'error':'Имя должно быть от 2 до 30 символов.'})
                avatar_path=''
                if avatar:
                    import base64,re
                    match=re.fullmatch(r'data:image/(png|jpeg|webp);base64,([A-Za-z0-9+/=]+)',avatar)
                    if not match:return self.reply(400,{'error':'Аватар должен быть PNG, JPG или WebP.'})
                    raw=base64.b64decode(match.group(2),validate=True)
                    if len(raw)>3*1024*1024:return self.reply(413,{'error':'Аватар должен быть меньше 3 МБ.'})
                    ext={'jpeg':'jpg','png':'png','webp':'webp'}[match.group(1)];avatar_path=f'/avatars/{user}.{ext}';folder=root/'avatars';folder.mkdir(exist_ok=True);(folder/f'{user}.{ext}').write_bytes(raw)
                con=account_db();old=con.execute('SELECT avatar FROM accounts WHERE username=?',(user,)).fetchone();stored=avatar_path or (old[0] if old else '')
                con.execute('UPDATE accounts SET display_name=?,about=?,avatar=? WHERE username=?',(display,about,stored,user));con.commit();con.close();return self.reply(200,{'username':user,'displayName':display,'about':about,'avatar':stored})
            except Exception as exc:return self.reply(400,{'error':str(exc)})
        if self.path.startswith('/api/videos/') and self.path.endswith('/view'):
            try:
                vid=int(self.path.split('/')[-2]);con=account_db();con.execute('UPDATE videos SET views=views+1 WHERE id=?',(vid,));con.commit();con.close();return self.reply(200,{'ok':True})
            except Exception:return self.reply(400,{'error':'Bad video id'})
        if self.path == '/api/posts':
            token=self.headers.get('Authorization','').removeprefix('Bearer ');author=lookup_session(token)
            if not author:return self.reply(401,{'error':'Войди, чтобы публиковать.'})
            try:
                data=json.loads(self.rfile.read(int(self.headers.get('Content-Length',0))));body=str(data.get('body','')).strip();options=[str(x).strip()[:100] for x in data.get('options',[]) if str(x).strip()]
                if not body:return self.reply(400,{'error':'Пост не может быть пустым.'})
                if options and len(options)<2:return self.reply(400,{'error':'Для опроса нужны минимум 2 варианта.'})
                con=account_db();cur=con.execute('INSERT INTO posts(author,body,options) VALUES(?,?,?)',(author,body,json.dumps(options,ensure_ascii=False)));con.commit();pid=cur.lastrowid;con.close();return self.reply(201,{'id':pid,'author':author,'body':body,'options':options,'votes':{},'created':'только что'})
            except Exception as exc:return self.reply(400,{'error':str(exc)})
        if self.path.startswith('/api/posts/') and self.path.endswith('/vote'):
            token=self.headers.get('Authorization','').removeprefix('Bearer ');author=lookup_session(token)
            if not author:return self.reply(401,{'error':'Войди, чтобы голосовать.'})
            try:
                pid=int(self.path.split('/')[-2]);data=json.loads(self.rfile.read(int(self.headers.get('Content-Length',0))));choice=int(data['choice']);con=account_db();row=con.execute('SELECT options,votes FROM posts WHERE id=?',(pid,)).fetchone()
                if not row:return self.reply(404,{'error':'Опрос не найден.'})
                options=json.loads(row[0]);votes=json.loads(row[1]);
                if choice<0 or choice>=len(options):return self.reply(400,{'error':'Вариант не найден.'})
                votes[author]=choice;con.execute('UPDATE posts SET votes=? WHERE id=?',(json.dumps(votes),pid));con.commit();con.close();return self.reply(200,{'votes':votes})
            except Exception as exc:return self.reply(400,{'error':str(exc)})
        if self.path not in ('/api/register', '/api/login'):
            return self.reply(404, {'error':'Неизвестный адрес'})
        try:
            size = int(self.headers.get('Content-Length', 0))
            if size > 4096: return self.reply(413, {'error':'Слишком большой запрос'})
            data = json.loads(self.rfile.read(size))
            username = str(data.get('username','')).strip()
            password = str(data.get('password',''))
            if len(username) < 2 or len(username) > 30 or len(password) < 8:
                return self.reply(400, {'error':'Имя: 2–30 символов, пароль: минимум 8 символов.'})
            con = account_db()
            row = con.execute('SELECT username,display_name,salt,password_hash FROM accounts WHERE username=?',(username,)).fetchone()
            if self.path == '/api/register':
                if row: con.close(); return self.reply(409, {'error':'Это имя уже занято.'})
                salt = secrets.token_bytes(16)
                digest = password_hash(password, salt)
                con.execute('INSERT INTO accounts(username,display_name,salt,password_hash) VALUES(?,?,?,?)',(username,username,salt,digest));con.commit()
                display = username
            else:
                if not row or not hmac.compare_digest(password_hash(password,row[2]),row[3]):
                    con.close(); return self.reply(401, {'error':'Неверное имя или пароль.'})
                username,display = row[0],row[1]
            con.close()
            token = issue_session(username)
            return self.reply(200, {'token':token,'username':username,'displayName':display})
        except Exception as exc:
            return self.reply(500, {'error':'Ошибка базы аккаунтов: '+str(exc)})

    def do_GET(self):
        if self.path == '/api/posts':
            con=account_db();rows=con.execute('SELECT id,author,body,options,votes,created_at FROM posts ORDER BY id DESC').fetchall();con.close();return self.reply(200,[{'id':r[0],'author':r[1],'body':r[2],'options':json.loads(r[3]),'votes':json.loads(r[4]),'created':r[5]} for r in rows])
        if self.path == '/api/database':
            con=account_db();users=con.execute('SELECT username,display_name,created_at FROM accounts ORDER BY created_at DESC').fetchall();count=con.execute('SELECT COUNT(*) FROM videos').fetchone()[0];con.close();return self.reply(200,{'accounts':[{'login':u[0],'name':u[1],'created':u[2]} for u in users],'videoCount':count,'databaseFile':str(DB_PATH)})
        if self.path == '/api/videos':
            con=account_db();rows=con.execute('SELECT id,title,description,author,views,created_at,is_short FROM videos ORDER BY id DESC').fetchall();con.close();return self.reply(200,[{'id':r[0],'title':r[1],'desc':r[2] or '', 'author':r[3],'views':r[4],'age':r[5],'isShort':bool(r[6]),'url':'/media/'+str(r[0])} for r in rows])
        if self.path.startswith('/media/'):
            try:
                vid=int(self.path.rsplit('/',1)[1]);con=account_db();row=con.execute('SELECT filename FROM videos WHERE id=?',(vid,)).fetchone();con.close()
                if not row:return self.send_error(404)
                f=root/'uploads'/row[0]
                types={'.webm':'video/webm','.mov':'video/quicktime','.ogv':'video/ogg','.m4v':'video/mp4','.mp4':'video/mp4'}
                ctype=types.get(f.suffix.lower(),'application/octet-stream');total=f.stat().st_size
                range_header=self.headers.get('Range');start=0;end=total-1;status=200
                if range_header and range_header.startswith('bytes='):
                    spec=range_header[6:].split(',',1)[0].strip();left,right=spec.split('-',1)
                    if left:start=int(left);end=min(int(right),total-1) if right else total-1
                    elif right:end=total-1;start=max(0,total-int(right))
                    if start>=total or end<start:return self.send_error(416)
                    status=206
                length=end-start+1;self.send_response(status);self.send_header('Content-Type',ctype);self.send_header('Content-Length',str(length));self.send_header('Accept-Ranges','bytes')
                if status==206:self.send_header('Content-Range',f'bytes {start}-{end}/{total}')
                self.end_headers()
                with f.open('rb') as stream:
                    stream.seek(start);remaining=length
                    while remaining:
                        chunk=stream.read(min(1024*1024,remaining))
                        if not chunk:break
                        self.wfile.write(chunk);remaining-=len(chunk)
                return
            except Exception:return self.send_error(404)
        if self.path == '/database':
            page="<!doctype html><meta charset='utf-8'><title>Kadr DB</title><style>body{font:16px Arial;background:#111;color:#eee;padding:30px}pre{white-space:pre-wrap;background:#202127;padding:20px;border-radius:12px}</style><h1>KADR database</h1><p>Passwords and password hashes are never shown.</p><pre id='d'>Loading...</pre><script>Promise.all(['/api/database','/api/videos'].map(x=>fetch(x).then(r=>r.json()).catch(()=>null))).then(([accounts,videos])=>document.querySelector('#d').textContent=JSON.stringify({accounts,videos},null,2))</script>".encode('utf-8')
            self.send_response(200)
            self.send_header('Content-Type','text/html; charset=utf-8')
            self.send_header('Content-Length',str(len(page)))
            self.end_headers()
            self.wfile.write(page)
            return
        if self.path == '/api/me':
            token = self.headers.get('Authorization','').removeprefix('Bearer ')
            username = lookup_session(token)
            if not username: return self.reply(401, {'error':'Сессия истекла'})
            con = account_db(); row=con.execute('SELECT username,display_name,about,avatar FROM accounts WHERE username=?',(username,)).fetchone();con.close()
            return self.reply(200, {'username':row[0],'displayName':row[1],'about':row[2],'avatar':row[3]})
        return super().do_GET()

def lan_ip():
    sock=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)
    try: sock.connect(('192.0.0.1',80)); return sock.getsockname()[0]
    except OSError: return 'IP-АДРЕС-КОМПЬЮТЕРА'
    finally: sock.close()

if __name__ == '__main__':
    account_db().close()
    server=ThreadingHTTPServer(('0.0.0.0',PORT),Handler)
    print('Кадр: http://127.0.0.1:'+str(PORT))
    print('Wi-Fi: http://'+lan_ip()+':'+str(PORT))
    print('SQLite: '+str(DB_PATH))
    print('Просмотр аккаунта и видео: http://127.0.0.1:'+str(PORT)+'/database')
    print('Видео хранятся в папке uploads рядом с сервером.')
    print('Оставь окно сервера открытым.')
    webbrowser.open('http://127.0.0.1:'+str(PORT))
    server.serve_forever()
