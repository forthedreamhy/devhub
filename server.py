from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs
import json, sqlite3, hashlib, secrets, os, datetime
import argparse, threading, webbrowser, re, time, ssl
from html import escape as html_escape
from app_config import load_config
import reporting
import weekly
import work_items
import credential_crypto
import password_policy
import defects
import weekly_export
import task_validation
import availability
import account_roles

ROOT = os.path.dirname(os.path.abspath(__file__))
DB = os.path.join(ROOT, 'project.db')
CONFIG = {'auth': {'token_ttl_seconds': 7200}}
BASE_PATH = ''

def app_path(request_target):
    path=urlparse(request_target).path or '/'
    if BASE_PATH and (path==BASE_PATH or path.startswith(BASE_PATH+'/')):
        path=path[len(BASE_PATH):] or '/'
    return path
ROLES = {'admin': '管理员', 'project_manager': '项目经理', 'dev_manager': '研发经理', 'dev': '研发', 'product': '需求', 'test': '测试'}

class DatabaseConnection(sqlite3.Connection):
    def __exit__(self, exc_type, exc_value, traceback):
        try:
            return super().__exit__(exc_type, exc_value, traceback)
        finally:
            self.close()

def revoke_sessions(user_id, keep=None):
    with connect() as db:
        if keep:
            db.execute('DELETE FROM auth_tokens WHERE user_id=? AND token_hash<>?',(user_id,hashlib.sha256(keep.encode()).hexdigest()))
        else:
            db.execute('DELETE FROM auth_tokens WHERE user_id=?',(user_id,))

def validate_assignees(db, ids):
    if not ids:
        raise ValueError('请至少指定一位成员')
    for uid in set(ids):
        if not db.execute('SELECT 1 FROM users WHERE id=? AND deleted_at IS NULL', (uid,)).fetchone():
            raise ValueError('任务成员不存在或已删除')

def task_members(db, body, task_id=None):
    existing = db.execute('SELECT user_id,role FROM assignments WHERE task_id=?',(task_id,)).fetchall() if task_id else []
    result = []
    for key, role in (('developers','开发人'),('reviewers','验收人')):
        values = body.get(key, [row['user_id'] for row in existing if row['role']==role])
        if not isinstance(values,list) or any(isinstance(value,bool) or not isinstance(value,(str,int)) for value in values):
            raise ValueError('任务人员需使用多选列表')
        result.extend((uid,role) for uid in sorted({int(value) for value in values}))
    validate_assignees(db,{uid for uid,role in result})
    return result

def archive_task(db, task_id, actor, deleted_at):
    task=db.execute('''SELECT t.*,p.name AS project_name,m.name AS module_name
        FROM tasks t LEFT JOIN projects p ON p.id=t.project_id
        LEFT JOIN modules m ON m.id=t.module_id WHERE t.id=?''',(task_id,)).fetchone()
    if not task:return False
    db.execute('''INSERT INTO deleted_tasks(
        task_id,title,description,status,start_date,end_date,progress,created_at,project_id,module_id,
        accepted_at,accepted_by,project_name,module_name,deleted_by,deleted_by_name,deleted_by_username,deleted_at
        ) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)''',(
        task['id'],task['title'],task['description'],task['status'],task['start_date'],task['end_date'],task['progress'],task['created_at'],
        task['project_id'],task['module_id'],task['accepted_at'],task['accepted_by'],task['project_name'],task['module_name'],
        actor['id'],actor['name'],actor['username'],deleted_at))
    return True

def connect():
    db = sqlite3.connect(DB, factory=DatabaseConnection)
    db.row_factory = sqlite3.Row
    db.execute('PRAGMA foreign_keys=ON')
    return db

def password_hash(password, salt=None):
    salt = salt or secrets.token_bytes(16)
    digest = hashlib.scrypt(password.encode(), salt=salt, n=2**14, r=8, p=5, maxmem=64*1024*1024)
    return 'scrypt$16384$8$5$' + salt.hex() + '$' + digest.hex()

def password_matches(password, saved):
    try:
        if saved.startswith('scrypt$'):
            _,n,r,p,salt_hex,digest_hex=saved.split('$')
            n,r,p=int(n),int(r),int(p)
            if (n,r,p)!=(16384,8,5):return False
        else:
            salt_hex, digest_hex = saved.split(':', 1)
            n,r,p=2**14,8,1
        actual = hashlib.scrypt(password.encode(), salt=bytes.fromhex(salt_hex), n=n, r=r, p=p, maxmem=64*1024*1024)
        return secrets.compare_digest(actual.hex(), digest_hex)
    except (ValueError, TypeError):
        return False

def init_db():
    with connect() as d:
        d.executescript('''
        CREATE TABLE IF NOT EXISTS projects(id INTEGER PRIMARY KEY, name TEXT NOT NULL UNIQUE, description TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS modules(id INTEGER PRIMARY KEY, project_id INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE, name TEXT NOT NULL, description TEXT NOT NULL DEFAULT '', UNIQUE(project_id,name));
        CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, username TEXT UNIQUE NOT NULL, name TEXT NOT NULL, role TEXT NOT NULL, password_hash TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS tasks(id INTEGER PRIMARY KEY, title TEXT NOT NULL, description TEXT DEFAULT '', status TEXT NOT NULL DEFAULT '待开始', start_date TEXT NOT NULL, end_date TEXT NOT NULL, progress INTEGER NOT NULL DEFAULT 0, created_at TEXT NOT NULL, accepted_at TEXT, accepted_by INTEGER REFERENCES users(id));
        CREATE TABLE IF NOT EXISTS deleted_tasks(archive_id INTEGER PRIMARY KEY AUTOINCREMENT, task_id INTEGER NOT NULL, title TEXT NOT NULL, description TEXT DEFAULT '', status TEXT NOT NULL, start_date TEXT NOT NULL, end_date TEXT NOT NULL, progress INTEGER NOT NULL, created_at TEXT NOT NULL, project_id INTEGER, module_id INTEGER, accepted_at TEXT, accepted_by INTEGER, project_name TEXT, module_name TEXT, deleted_by INTEGER NOT NULL, deleted_by_name TEXT NOT NULL, deleted_by_username TEXT NOT NULL, deleted_at TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS assignments(task_id INTEGER NOT NULL REFERENCES tasks(id) ON DELETE CASCADE, user_id INTEGER NOT NULL REFERENCES users(id), role TEXT NOT NULL CHECK(role IN ('开发人','验收人')), PRIMARY KEY(task_id,user_id,role));
        CREATE TABLE IF NOT EXISTS updates(id INTEGER PRIMARY KEY, task_id INTEGER NOT NULL REFERENCES tasks(id) ON DELETE CASCADE, user_id INTEGER NOT NULL REFERENCES users(id), percent INTEGER NOT NULL, note TEXT NOT NULL, update_date TEXT NOT NULL, created_at TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS auth_tokens(token_hash TEXT PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE, created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL);
        CREATE INDEX IF NOT EXISTS auth_tokens_user_id ON auth_tokens(user_id);
        CREATE INDEX IF NOT EXISTS auth_tokens_expiry ON auth_tokens(expires_at);
        ''')
        if 'project_id' not in {row['name'] for row in d.execute('PRAGMA table_info(tasks)')}:
            d.execute('ALTER TABLE tasks ADD COLUMN project_id INTEGER REFERENCES projects(id)')
        if 'module_id' not in {row['name'] for row in d.execute('PRAGMA table_info(tasks)')}:
            d.execute('ALTER TABLE tasks ADD COLUMN module_id INTEGER REFERENCES modules(id) ON DELETE SET NULL')
        if 'accepted_at' not in {row['name'] for row in d.execute('PRAGMA table_info(tasks)')}:
            d.execute('ALTER TABLE tasks ADD COLUMN accepted_at TEXT')
        if 'accepted_by' not in {row['name'] for row in d.execute('PRAGMA table_info(tasks)')}:
            d.execute('ALTER TABLE tasks ADD COLUMN accepted_by INTEGER REFERENCES users(id)')
        if 'deleted_at' not in {row['name'] for row in d.execute('PRAGMA table_info(users)')}:
            d.execute('ALTER TABLE users ADD COLUMN deleted_at TEXT')
        d.execute("""UPDATE users SET role=CASE WHEN EXISTS(
            SELECT 1 FROM assignments WHERE user_id=users.id AND role IN ('测试','验收人')
        ) THEN 'test' ELSE 'dev' END WHERE role='member'""")
        if 'must_change_password' not in {row['name'] for row in d.execute('PRAGMA table_info(users)')}:
            d.execute('ALTER TABLE users ADD COLUMN must_change_password INTEGER NOT NULL DEFAULT 0')
        account_roles.init_schema(d)
        if d.execute('SELECT COUNT(*) FROM users').fetchone()[0] == 0:
            bootstrap=CONFIG.get('bootstrap_admin',{})
            username=bootstrap.get('username','admin');name=bootstrap.get('name','管理员')
            if not isinstance(username,str) or not re.fullmatch(r'[A-Za-z0-9_]{3,40}',username):
                raise ValueError('bootstrap_admin.username 无效')
            if not isinstance(name,str) or not name.strip() or len(name)>50:
                raise ValueError('bootstrap_admin.name 无效')
            d.execute('INSERT INTO users(username,name,role,password_hash,must_change_password) VALUES(?,?,?,?,1)',
                (username,name,'admin',password_hash(username)))
        if d.execute('SELECT 1 FROM tasks WHERE project_id IS NULL').fetchone():
            project=d.execute('SELECT id FROM projects ORDER BY id LIMIT 1').fetchone()
            project_id=project['id'] if project else d.execute('INSERT INTO projects(name,description,created_at) VALUES(?,?,?)',('默认项目','',datetime.datetime.now().isoformat(timespec='seconds'))).lastrowid
            d.execute('UPDATE tasks SET project_id=? WHERE project_id IS NULL',(project_id,))
        if sum(bool(row['pk']) for row in d.execute('PRAGMA table_info(assignments)')) != 3:
            d.execute("""CREATE TABLE assignments_v2(
                task_id INTEGER NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
                user_id INTEGER NOT NULL REFERENCES users(id),
                role TEXT NOT NULL CHECK(role IN ('开发人','验收人')),
                PRIMARY KEY(task_id,user_id,role))""")
            d.execute("""INSERT INTO assignments_v2(task_id,user_id,role)
                SELECT DISTINCT task_id,user_id,CASE WHEN role IN ('测试','验收','验收人') THEN '验收人' ELSE '开发人' END FROM assignments""")
            d.execute('DROP TABLE assignments')
            d.execute('ALTER TABLE assignments_v2 RENAME TO assignments')
        d.execute('DELETE FROM auth_tokens WHERE expires_at<=?',(int(time.time()),))
        reporting.init_schema(d)
        weekly.init_schema(d)
        credential_crypto.init_schema(d)
        defects.init_schema(d)

class Handler(BaseHTTPRequestHandler):
    def log_message(self,*args): pass
    def body(self):
        try:
            result=json.loads(self.rfile.read(int(self.headers.get('Content-Length','0'))) or b'{}')
            return result if isinstance(result,dict) else {}
        except Exception: return {}
    def send(self,obj,status=200,cookie=None):
        data=json.dumps(obj,ensure_ascii=False).encode()
        self.send_response(status); self.send_header('Content-Type','application/json; charset=utf-8'); self.send_header('Content-Length',str(len(data))); self.send_header('Cache-Control','no-store')
        if cookie: self.send_header('Set-Cookie',cookie)
        if status==401:self.send_header('WWW-Authenticate','Bearer realm="development-management"')
        self.send_header('X-Content-Type-Options','nosniff')
        self.end_headers(); self.wfile.write(data)
    def password_change_required(self,user):
        return self.send({'error':'首次登录必须先修改密码','code':'PASSWORD_CHANGE_REQUIRED','must_change_password':True,'user':dict(user)},403)
    def user(self):
        token=self.session_id()
        if not token:return None
        digest=hashlib.sha256(token.encode()).hexdigest()
        with connect() as d:
            row=d.execute('''SELECT u.id,u.username,u.name,u.role,u.must_change_password FROM users u JOIN auth_tokens t ON t.user_id=u.id
            WHERE t.token_hash=? AND t.expires_at>? AND u.deleted_at IS NULL''',(digest,int(time.time()))).fetchone()
            return account_roles.enrich(d,row) if row else None
    def session_id(self):
        auth=self.headers.get('Authorization','').split()
        return auth[1] if len(auth)==2 and auth[0].lower()=='bearer' and len(auth[1])<=512 else None
    def manage_user(self, path, body, actor):
        if not account_roles.has(actor,'admin'):
            return self.send({'error':'只有管理员可以管理账号'},403)
        if body.get('password'):return self.send({'error':'账号密码必须使用加密报文提交'},400)
        if 'encrypted_password' in body:
            try:
                with connect() as d:credentials=credential_crypto.decrypt(d,CONFIG['login_encryption'],body['encrypted_password'])
                body={**body,'password':credentials.get('password','')}
            except ValueError as exc:return self.send({'error':str(exc)},400)
        parts = path.rstrip('/').split('/')
        deleting = len(parts) == 5 and parts[4] == 'delete'
        creating = len(parts) == 3
        if not creating and (len(parts) not in (4,5) or (len(parts)==5 and not deleting)):
            return self.send({'error':'接口不存在'},404)
        try:
            target_id = None if creating else int(parts[3])
            with connect() as d:
                d.execute('BEGIN IMMEDIATE')
                current = d.execute('SELECT id,role FROM users WHERE id=? AND deleted_at IS NULL',(actor['id'],)).fetchone()
                if current:current=account_roles.enrich(d,current)
                if not current or not account_roles.has(current,'admin'):
                    return self.send({'error':'只有管理员可以管理账号'},403)
                target = None if creating else d.execute('SELECT * FROM users WHERE id=? AND deleted_at IS NULL',(target_id,)).fetchone()
                if target:target=account_roles.enrich(d,target)
                if not creating and not target:
                    return self.send({'error':'账号不存在'},404)
                if deleting:
                    if target_id == actor['id']:
                        return self.send({'error':'不能删除当前登录账号'},400)
                    if account_roles.has(target,'admin') and d.execute("SELECT COUNT(*) FROM users WHERE deleted_at IS NULL AND EXISTS(SELECT 1 FROM user_roles r WHERE r.user_id=users.id AND r.role='admin')").fetchone()[0] <= 1:
                        return self.send({'error':'至少需要保留一个管理员账号'},400)
                    d.execute('UPDATE users SET deleted_at=? WHERE id=?',(datetime.datetime.now().isoformat(timespec='seconds'),target_id))
                    d.execute('DELETE FROM assignments WHERE user_id=?',(target_id,))
                    d.execute('DELETE FROM bug_assignees WHERE user_id=?',(target_id,))
                else:
                    username = str(body.get('username', target['username'] if target else '')).strip()
                    name = str(body.get('name', target['name'] if target else '')).strip()
                    selected_roles=account_roles.parse(body,target['roles'] if target else None)
                    role=selected_roles[0]
                    password = body.get('password', '')
                    if not re.fullmatch(r'[A-Za-z0-9_]{3,40}', username):
                        return self.send({'error':'账号需为3–40位字母、数字或下划线'},400)
                    if not name or len(name)>50 or role not in ROLES:
                        return self.send({'error':'请填写姓名并选择有效角色'},400)
                    if creating or password:
                        try:password_policy.validate(password)
                        except ValueError as exc:return self.send({'error':str(exc)},400)
                    if not creating and target_id==actor['id'] and 'admin' not in selected_roles:
                        return self.send({'error':'不能取消当前登录账号的管理员角色'},400)
                    if creating:
                        target_id=d.execute('INSERT INTO users(username,name,role,password_hash) VALUES(?,?,?,?)',(username,name,role,password_hash(password))).lastrowid
                    else:
                        d.execute('UPDATE users SET username=?,name=?,role=? WHERE id=?',(username,name,role,target_id))
                        if password:
                            d.execute('UPDATE users SET password_hash=? WHERE id=?',(password_hash(password),target_id))
                if not deleting:account_roles.save(d,target_id,selected_roles)
            if deleting or (not creating and password):
                revoke_sessions(target_id, keep=self.session_id() if target_id==actor['id'] else None)
            return self.send({'ok':True,'id':target_id})
        except sqlite3.IntegrityError:
            return self.send({'error':'账号已被使用（包括已删除账号），请更换账号'},409)
        except (ValueError,TypeError):
            return self.send({'error':'账号参数无效'},400)
    def do_GET(self):
        target=urlparse(self.path)
        raw_path=target.path or '/'
        if BASE_PATH and raw_path==BASE_PATH:
            self.send_response(308);self.send_header('Location',BASE_PATH+'/'+(('?'+target.query) if target.query else ''));self.send_header('Content-Length','0');self.end_headers();return
        p=app_path(self.path)
        if p in ('/','/favicon.svg','/favicon.ico','/client_credentials.js'):
            try:
                filename={'/':'index.html','/favicon.svg':'favicon.svg','/favicon.ico':'favicon.ico','/client_credentials.js':'client_credentials.js'}[p]
                with open(os.path.join(ROOT,filename),'rb') as page:data=page.read()
            except OSError:return self.send({'error':'文件不存在'},404)
            if p=='/':
                html=data.decode('utf-8').replace('__DEVHUB_BASE_PATH__',html_escape(BASE_PATH,quote=True)).replace('__DEVHUB_BASE_PATH_JSON__',json.dumps(BASE_PATH))
                data=html.encode('utf-8')
            content_type={'/':'text/html; charset=utf-8','/favicon.svg':'image/svg+xml','/favicon.ico':'image/x-icon','/client_credentials.js':'application/javascript; charset=utf-8'}[p]
            self.send_response(200);self.send_header('Content-Type',content_type);self.send_header('Content-Length',str(len(data)));self.send_header('Cache-Control','no-store');self.end_headers();self.wfile.write(data);return
        if p=='/api/auth/public-key':
            with connect() as d:result=credential_crypto.challenge(d,CONFIG['login_encryption'])
            return self.send(result)
        u=self.user()
        if p=='/api/me':
            if self.session_id() and not u:return self.send({'error':'登录已过期，请重新登录'},401)
            return self.send({'user':dict(u) if u else None})
        if not u:return self.send({'error':'请先登录'},401)
        if u['must_change_password']:return self.password_change_required(u)
        if p=='/api/developer-availability':
            if not account_roles.can_view(u,'availability'):return self.send({'error':'无人员排期菜单权限'},403)
            query=parse_qs(urlparse(self.path).query)
            try:
                with connect() as d:result=availability.data(d,query.get('start',[''])[0],query.get('end',[''])[0],query.get('include_bugs',['1'])[0]=='1',query.get('only_idle',['1'])[0]=='1')
                return self.send(result)
            except (ValueError,TypeError):return self.send({'error':'请填写有效的起止日期，结束日期不得早于开始日期'},400)
        if p=='/api/bugs':
            with connect() as d:result=defects.data(d,u)
            return self.send(result)
        bug_detail=re.fullmatch(r'/api/bugs/(\d+)',p)
        if bug_detail:
            with connect() as d:result=defects.detail(d,int(bug_detail[1]),u)
            return self.send(result if result else {'error':'缺陷不存在'},200 if result else 404)
        if p=='/api/notifications':
            with connect() as d:result={**reporting.data(d,u),**weekly.data(d,u)}
            return self.send(result)
        if p=='/api/todos':
            with connect() as d:result=work_items.data(d,u)
            return self.send({'todos':result})
        weekly_detail=re.fullmatch(r'/api/weekly-requests/(\d+)',p)
        if weekly_detail:
            if not account_roles.can_view(u,'weekly-management'):return self.send({'error':'无周报管理菜单权限'},403)
            with connect() as d:result=weekly.detail(d,int(weekly_detail[1]))
            return self.send(result if result else {'error':'周报任务不存在'},200 if result else 404)
        report_detail=re.fullmatch(r'/api/report-requests/(\d+)',p)
        if report_detail:
            if not account_roles.can_view(u,'project-management'):return self.send({'error':'无项目管理菜单权限'},403)
            with connect() as d:result=reporting.detail(d,int(report_detail[1]))
            return self.send(result if result else {'error':'汇报通知不存在'},200 if result else 404)
        if p=='/api/users':
            if not account_roles.has(u,'admin'):return self.send({'error':'只有管理员可以管理账号'},403)
            with connect() as d:users=[account_roles.enrich(d,x) for x in d.execute('SELECT id,username,name,role FROM users WHERE deleted_at IS NULL ORDER BY id')]
            return self.send({'users':users,'roles':ROLES})
        if p=='/api/deleted-tasks':
            if not account_roles.has(u,'admin'):return self.send({'error':'只有管理员可以查看已删任务'},403)
            with connect() as d:deleted_tasks=[dict(row) for row in d.execute('SELECT * FROM deleted_tasks ORDER BY deleted_at DESC,archive_id DESC')]
            return self.send({'deleted_tasks':deleted_tasks})
        if p=='/api/data':
            requested=parse_qs(urlparse(self.path).query).get('task_scope',[None])[0]
            task_scope=requested or ('all' if account_roles.has(u,'admin') else 'mine')
            if task_scope not in ('mine','all'):return self.send({'error':'任务范围无效'},400)
            if task_scope=='all' and not any(account_roles.has(u,r) for r in ('admin','dev')):return self.send({'error':'当前角色只能查看自己的任务'},403)
            with connect() as d:
                if account_roles.has(u,'admin'):
                    users=[account_roles.enrich(d,x) for x in d.execute('SELECT id,username,name,role FROM users WHERE deleted_at IS NULL ORDER BY id')]
                    rows=d.execute('SELECT * FROM tasks ORDER BY id DESC').fetchall()
                else:
                    users=[account_roles.enrich(d,x) for x in d.execute('''SELECT id,username,name,role FROM users WHERE deleted_at IS NULL AND (id=? OR id IN (
                        SELECT a.user_id FROM assignments a JOIN assignments own ON own.task_id=a.task_id WHERE own.user_id=?)) ORDER BY id''',(u['id'],u['id']))]
                    rows=d.execute('SELECT * FROM tasks WHERE EXISTS(SELECT 1 FROM assignments WHERE task_id=tasks.id AND user_id=?) ORDER BY id DESC',(u['id'],)).fetchall()
                if task_scope=='mine':
                    rows=d.execute('SELECT * FROM tasks WHERE EXISTS(SELECT 1 FROM assignments WHERE task_id=tasks.id AND user_id=?) ORDER BY id DESC',(u['id'],)).fetchall()
                elif account_roles.has(u,'dev'):rows=d.execute('SELECT * FROM tasks ORDER BY id DESC').fetchall()
                if account_roles.has(u,'admin') or task_scope=='all':
                    projects=[dict(x) for x in d.execute('SELECT * FROM projects ORDER BY id DESC')]
                else:
                    projects=[dict(x) for x in d.execute('SELECT * FROM projects WHERE EXISTS(SELECT 1 FROM tasks t JOIN assignments a ON a.task_id=t.id WHERE t.project_id=projects.id AND a.user_id=?) ORDER BY id DESC',(u['id'],))]
                project_ids={project['id'] for project in projects}
                modules=[dict(x) for x in d.execute('SELECT * FROM modules ORDER BY id') if x['project_id'] in project_ids]
                managed_projects=[dict(r) for r in d.execute('''SELECT p.*,
                    (SELECT COUNT(*) FROM modules m WHERE m.project_id=p.id) AS module_count,
                    (SELECT COUNT(*) FROM tasks t WHERE t.project_id=p.id) AS task_count,
                    COALESCE((SELECT AVG(t.progress) FROM tasks t WHERE t.project_id=p.id),0) AS average_progress
                    FROM projects p ORDER BY p.id DESC''')]
                tasks=[]
                for t in rows:
                    x=dict(t);x['assignees']=[dict(a) for a in d.execute('SELECT u.id,u.name,u.username,a.role FROM assignments a JOIN users u ON u.id=a.user_id WHERE a.task_id=?',(t['id'],))]
                    accepted_by=d.execute('SELECT name FROM users WHERE id=?',(t['accepted_by'],)).fetchone() if t['accepted_by'] else None
                    x['accepted_by_name']=accepted_by['name'] if accepted_by else None
                    x['updates']=[dict(a) for a in d.execute('SELECT x.id,x.percent,x.note,x.update_date,x.created_at,u.name FROM updates x JOIN users u ON u.id=x.user_id WHERE x.task_id=? ORDER BY x.update_date DESC,x.id DESC',(t['id'],))]
                    latest=d.execute('SELECT created_at,note FROM updates WHERE task_id=? ORDER BY created_at DESC,id DESC LIMIT 1',(t['id'],)).fetchone()
                    x['progress_updated_at']=latest['created_at'] if latest else None
                    x['progress_note']=latest['note'] if latest else ''
                    x['report_reminders']=reporting.task_reminders(d,t['id'],u,x['progress_updated_at'])
                    tasks.append(x)
                report_data=reporting.data(d,u)
                weekly_data=weekly.data(d,u)
                todos=work_items.data(d,u)
                bug_data=defects.data(d,u)
            return self.send({'user':dict(u),'users':users,'tasks':tasks,'projects':projects,'modules':modules,'managed_projects':managed_projects,'task_scope':task_scope,'todos':todos,**report_data,**weekly_data,**bug_data})
        return self.send({'error':'Not found'},404)
    def do_POST(self):
        p=app_path(self.path); b=self.body(); u=self.user()
        if p=='/api/login':
            try:
                with connect() as d:credentials=credential_crypto.decrypt(d,CONFIG['login_encryption'],b)
                if not isinstance(credentials.get('username'),str) or not isinstance(credentials.get('password'),str):return self.send({'error':'登录凭据无效'},400)
                b=credentials
            except ValueError as exc:return self.send({'error':str(exc)},400)
            with connect() as d:r=d.execute('SELECT * FROM users WHERE username=? AND deleted_at IS NULL',(str(b.get('username','')).strip(),)).fetchone()
            if not r or not password_matches(str(b.get('password','')),r['password_hash']):return self.send({'error':'账号或密码不正确'},401)
            token=secrets.token_urlsafe(32);now=int(time.time());ttl=CONFIG['auth']['token_ttl_seconds']
            with connect() as d:
                current=d.execute('SELECT password_hash FROM users WHERE id=? AND deleted_at IS NULL',(r['id'],)).fetchone()
                if not current or current['password_hash']!=r['password_hash']:return self.send({'error':'账号已更新，请重新登录'},401)
                if not r['password_hash'].startswith('scrypt$'):
                    d.execute('UPDATE users SET password_hash=? WHERE id=?',(password_hash(str(b.get('password',''))),r['id']))
                d.execute('DELETE FROM auth_tokens WHERE expires_at<=?',(now,))
                d.execute('INSERT INTO auth_tokens VALUES(?,?,?,?)',(hashlib.sha256(token.encode()).hexdigest(),r['id'],now,now+ttl))
                login_roles=account_roles.roles(d,r['id'])
            return self.send({'user':{'id':r['id'],'username':r['username'],'name':r['name'],'role':r['role'],'roles':login_roles,'menus':account_roles.menu_permissions({'roles':login_roles}),'must_change_password':bool(r['must_change_password'])},'must_change_password':bool(r['must_change_password']),'token':token,'token_type':'Bearer','expires_in':ttl,'expires_at':now+ttl})
        if p=='/api/logout':
            token=self.session_id()
            if token:
                with connect() as d:d.execute('DELETE FROM auth_tokens WHERE token_hash=?',(hashlib.sha256(token.encode()).hexdigest(),))
            return self.send({'ok':True})
        if not u:return self.send({'error':'请先登录'},401)
        if u['must_change_password'] and p!='/api/account/change-password':return self.password_change_required(u)
        admin=account_roles.has(u,'admin')
        def err(msg,code=400):return self.send({'error':msg},code)
        bug_action=re.fullmatch(r'/api/bugs/(\d+)(/delete)?',p)
        if p=='/api/bugs' or bug_action:
            try:
                with connect() as d:
                    d.execute('BEGIN IMMEDIATE')
                    if bug_action and bug_action[2]:
                        if not admin:return err('只有管理员可以删除缺陷',403)
                        bug_id=int(bug_action[1])
                        if not d.execute('SELECT 1 FROM bugs WHERE id=?',(bug_id,)).fetchone():return err('缺陷不存在',404)
                        d.execute('DELETE FROM bugs WHERE id=?',(bug_id,));result={'ok':True}
                    else:result=defects.save(d,b,u,int(bug_action[1]) if bug_action else None)
                return self.send(result)
            except PermissionError as exc:return err(str(exc),403)
            except LookupError as exc:return err(str(exc),404)
            except (ValueError,TypeError,OverflowError) as exc:return err(str(exc) or '缺陷参数无效')
        if p=='/api/account/change-password':
            try:
                with connect() as d:credentials=credential_crypto.decrypt(d,CONFIG['login_encryption'],b)
                current=credentials.get('current_password');new=credentials.get('new_password');confirmation=credentials.get('confirm_password')
                if not isinstance(current,str) or not current:return err('请填写当前密码')
                password_policy.validate(new)
                if new!=confirmation:return err('两次输入的新密码不一致')
                if secrets.compare_digest(current.encode(),new.encode()):return err('新密码不能与当前密码相同')
                with connect() as d:
                    d.execute('BEGIN IMMEDIATE')
                    row=d.execute('SELECT password_hash FROM users WHERE id=? AND deleted_at IS NULL',(u['id'],)).fetchone()
                    if not row or not password_matches(current,row['password_hash']):return err('当前密码不正确')
                    if u['must_change_password'] and new==u['username']:return err('新密码不能与账号相同')
                    d.execute('UPDATE users SET password_hash=?,must_change_password=0 WHERE id=?',(password_hash(new),u['id']))
                    d.execute('DELETE FROM auth_tokens WHERE user_id=?',(u['id'],))
                return self.send({'ok':True,'reauthenticate':True})
            except (ValueError,TypeError) as exc:return err(str(exc) or '密码参数无效')
        if p=='/api/weekly-requests/export':
            if not admin:return err('只有管理员可以导出周报',403)
            try:
                with connect() as d:
                    d.execute('BEGIN')
                    reports=weekly_export.snapshot(d,b.get('request_ids'))
                data=weekly_export.build(reports)
            except LookupError as exc:return err(str(exc),404)
            except (ValueError,TypeError) as exc:return err(str(exc) or '周报导出参数无效')
            from urllib.parse import quote
            filename='DevHub-周报汇总-'+datetime.date.today().strftime('%Y%m%d')+'.xlsx'
            self.send_response(200)
            self.send_header('Content-Type','application/vnd.openxmlformats-officedocument.spreadsheetml.sheet')
            self.send_header('Content-Disposition',"attachment; filename=\"DevHub-weekly.xlsx\"; filename*=UTF-8''"+quote(filename))
            self.send_header('Content-Length',str(len(data)))
            self.send_header('Cache-Control','no-store')
            self.send_header('X-Content-Type-Options','nosniff')
            self.end_headers();self.wfile.write(data)
            return
        if p=='/api/weekly-requests':
            if not admin:return err('只有管理员可以创建周报填写任务',403)
            try:
                with connect() as d:
                    d.execute('BEGIN IMMEDIATE')
                    result=weekly.publish(d,b,u['id'])
                return self.send(result)
            except (ValueError,TypeError,OverflowError) as exc:return err(str(exc) or '周报参数无效')
        weekly_action=re.fullmatch(r'/api/weekly-requests/(\d+)/(submit|read)',p)
        if weekly_action:
            try:
                request_id=int(weekly_action[1])
                with connect() as d:
                    if weekly_action[2]=='submit':
                        result=weekly.submit(d,request_id,u['id'],b)
                    else:
                        changed=d.execute('UPDATE weekly_entries SET read_at=COALESCE(read_at,?) WHERE request_id=? AND user_id=?',(int(time.time()),request_id,u['id']))
                        result={'ok':True} if changed.rowcount else None
                return self.send(result if result else {'error':'该周报任务未分配给你'},200 if result else 403)
            except (ValueError,TypeError) as exc:return err(str(exc))
        if p=='/api/report-requests':
            if not admin:return err('只有管理员可以发布进度汇报',403)
            try:
                with connect() as d:
                    d.execute('BEGIN IMMEDIATE')
                    result=reporting.publish(d,b,u['id'])
                return self.send(result)
            except (ValueError,TypeError,OverflowError) as exc:return err(str(exc) or '汇报参数无效')
        report_read=re.fullmatch(r'/api/report-requests/(\d+)/read',p)
        if report_read:
            with connect() as d:
                result=d.execute('UPDATE report_notifications SET read_at=COALESCE(read_at,?) WHERE request_id=? AND user_id=?',(int(time.time()),int(report_read[1]),u['id']))
                found=result.rowcount
            return self.send({'ok':True} if found else {'error':'通知不存在'},200 if found else 404)
        if p=='/api/users' or p.startswith('/api/users/'):
            return self.manage_user(p,b,u)
        module_create=re.fullmatch(r'/api/projects/(\d+)/modules',p)
        module_route=re.fullmatch(r'/api/modules/(\d+)(/delete)?',p)
        if module_create or module_route:
            if not admin:return err('只有管理员可以管理模块',403)
            try:
                with connect() as d:
                    d.execute('BEGIN IMMEDIATE')
                    if module_create:
                        project_id=int(module_create[1])
                        if not d.execute('SELECT 1 FROM projects WHERE id=?',(project_id,)).fetchone():return err('项目不存在',404)
                    else:
                        module_id=int(module_route[1])
                        if not d.execute('SELECT 1 FROM modules WHERE id=?',(module_id,)).fetchone():return err('模块不存在',404)
                        if module_route[2]:
                            d.execute('DELETE FROM modules WHERE id=?',(module_id,))
                    if not (module_route and module_route[2]):
                        name=str(b.get('name','')).strip();description=str(b.get('description','')).strip()
                        if not name or len(name)>100:return err('模块名称不能为空且不得超过100字')
                        if module_create:
                            module_id=d.execute('INSERT INTO modules(project_id,name,description) VALUES(?,?,?)',(project_id,name,description)).lastrowid
                        else:
                            d.execute('UPDATE modules SET name=?,description=? WHERE id=?',(name,description,module_id))
                return self.send({'ok':True,'id':module_id})
            except sqlite3.IntegrityError:return err('同一项目中模块名称不能重复',409)
            except (ValueError,TypeError):return err('模块参数无效')
        if p=='/api/projects' or p.startswith('/api/projects/'):
            if not admin:return err('只有管理员可以管理项目',403)
            project_route=re.fullmatch(r'/api/projects/(\d+)(/delete)?',p)
            if p!='/api/projects' and not project_route:return err('接口不存在',404)
            deleting=bool(project_route and project_route[2])
            try:
                if deleting:
                    project_id=int(project_route[1])
                    with connect() as d:
                        d.execute('BEGIN IMMEDIATE')
                        if not d.execute('SELECT 1 FROM projects WHERE id=?',(project_id,)).fetchone():return err('项目不存在',404)
                        count=d.execute('SELECT COUNT(*) FROM tasks WHERE project_id=?',(project_id,)).fetchone()[0]
                        bug_count=d.execute('SELECT COUNT(*) FROM bugs WHERE project_id=?',(project_id,)).fetchone()[0]
                        deleted_at=datetime.datetime.now().isoformat(timespec='seconds')
                        for task_row in d.execute('SELECT id FROM tasks WHERE project_id=?',(project_id,)).fetchall():archive_task(d,task_row['id'],u,deleted_at)
                        # Task foreign keys cascade to assignments and progress records.
                        d.execute('DELETE FROM tasks WHERE project_id=?',(project_id,))
                        d.execute('DELETE FROM projects WHERE id=?',(project_id,))
                    return self.send({'ok':True,'id':project_id,'deleted_tasks':count,'deleted_bugs':bug_count})
                name=str(b.get('name','')).strip();description=str(b.get('description','')).strip()
                if not name or len(name)>100:return err('项目名称不能为空且不得超过100字')
                with connect() as d:
                    if p=='/api/projects':
                        project_id=d.execute('INSERT INTO projects(name,description,created_at) VALUES(?,?,?)',(name,description,datetime.datetime.now().isoformat(timespec='seconds'))).lastrowid
                    else:
                        project_id=int(p.split('/')[3])
                        if not d.execute('SELECT 1 FROM projects WHERE id=?',(project_id,)).fetchone():return err('项目不存在',404)
                        d.execute('UPDATE projects SET name=?,description=? WHERE id=?',(name,description,project_id))
                return self.send({'ok':True,'id':project_id})
            except sqlite3.IntegrityError:
                return err('项目删除失败，数据未更改' if deleting else '项目名称已存在',409)
            except (ValueError,TypeError):return err('项目参数无效')
        if p=='/api/tasks':
            if not admin:return err('只有管理员可以新建任务',403)
            if 'assignees' in b or 'roles' in b:return err('请按开发人和验收人分组指定任务人员')
            try:title,description=task_validation.validate(b.get('title'),b.get('description',''))
            except ValueError as exc:return err(str(exc))
            try:
                start=b['start_date'];end=b['end_date']
                if not title or end<start:raise ValueError()
                with connect() as d:
                    members=task_members(d,b)
                    project_id=int(b['project_id'])
                    project=d.execute('SELECT name FROM projects WHERE id=?',(project_id,)).fetchone()
                    if not project or project['name']=='默认项目':return err('请选择实际项目，请先新建项目或修改默认项目名称')
                    module_id=int(b['module_id']) if b.get('module_id') else None
                    if module_id is None:return err('请选择项目下的模块；没有模块时请先在项目管理中添加')
                    if module_id and not d.execute('SELECT 1 FROM modules WHERE id=? AND project_id=?',(module_id,project_id)).fetchone():return err('模块不属于所选项目')
                    status=b.get('status','待开始')
                    if status not in ('待开始','进行中','已完成'):return err('任务状态无效')
                    progress=max(0,min(100,int(b.get('progress',0))))
                    if progress==100:status='已完成'
                    cur=d.execute('INSERT INTO tasks(title,description,status,start_date,end_date,progress,created_at,project_id,module_id) VALUES(?,?,?,?,?,?,?,?,?)',(title,description,status,start,end,progress,datetime.datetime.now().isoformat(timespec='seconds'),project_id,module_id))
                    for uid,role in members:d.execute('INSERT INTO assignments(task_id,user_id,role) VALUES(?,?,?)',(cur.lastrowid,uid,role))
                return self.send({'ok':True})
            except Exception:return err('请填写有效的任务信息并至少指定一位成员')
        if p.startswith('/api/tasks/'):
            parts=p.split('/')
            try:tid=int(parts[3])
            except (ValueError,IndexError):return err('任务参数无效')
            action=parts[4] if len(parts)>4 else ''
            with connect() as d: task=d.execute('SELECT * FROM tasks WHERE id=?',(tid,)).fetchone()
            if not task:return err('任务不存在',404)
            if action=='delete':
                if not admin:return err('只有管理员可以删除任务',403)
                with connect() as d:
                    d.execute('BEGIN IMMEDIATE')
                    if not archive_task(d,tid,u,datetime.datetime.now().isoformat(timespec='seconds')):return err('任务不存在',404)
                    d.execute('DELETE FROM tasks WHERE id=?',(tid,))
                return self.send({'ok':True})
            if action=='accept':
                try:
                    with connect() as d:
                        d.execute('BEGIN IMMEDIATE')
                        current=d.execute('SELECT status,accepted_at FROM tasks WHERE id=?',(tid,)).fetchone()
                        if current['status']!='已完成':return err('任务完成后才能验收')
                        if not d.execute("SELECT 1 FROM assignments WHERE task_id=? AND user_id=? AND role='验收人'",(tid,u['id'])).fetchone():return err('只有该任务的验收人员可以验收',403)
                        if current['accepted_at']:return err('任务已验收',409)
                        d.execute('UPDATE tasks SET accepted_at=?,accepted_by=? WHERE id=?',(datetime.datetime.now().isoformat(timespec='seconds'),u['id'],tid))
                    return self.send({'ok':True})
                except sqlite3.Error:return err('验收失败，请重试')
            if action=='updates':
                try:
                    pct=max(0,min(100,int(b['percent'])));day=str(b.get('update_date',datetime.date.today().isoformat()));today=datetime.date.today().isoformat()
                    report_id=int(b['report_request_id']) if b.get('report_request_id') else None
                    note=str(b.get('note','')).strip()
                    if len(note)>200:return err('进度说明不能超过200字')
                    with connect() as d:
                        d.execute('BEGIN IMMEDIATE')
                        assigned=d.execute('SELECT 1 FROM assignments WHERE task_id=? AND user_id=?',(tid,u['id'])).fetchone()
                        if not admin and not assigned:return err('只有任务成员可以提交进度',403)
                        pending=d.execute('''SELECT i.request_id FROM report_items i JOIN report_requests r ON r.id=i.request_id
                            WHERE i.task_id=? AND i.user_id=? AND i.submitted_at IS NULL AND r.starts_at<=?''',(tid,u['id'],int(time.time()))).fetchall() if assigned else []
                        if report_id:
                            request=d.execute('''SELECT r.starts_at FROM report_requests r JOIN report_items i ON i.request_id=r.id
                                WHERE r.id=? AND i.task_id=? AND i.user_id=?''',(report_id,tid,u['id'])).fetchone()
                            if not request or not assigned:return err('你不在本轮该任务的汇报名单中',403)
                            if int(time.time())<request['starts_at']:return err('尚未到本轮汇报开始时间')
                            if not note:return err('请填写本次进度汇报说明')
                            day=today
                        elif pending:
                            if not note:return err('请填写本次进度汇报说明')
                            day=today
                        elif not admin and not (task['start_date']<=day<=min(task['end_date'],today)):return err('当前不在任务进度填写时间范围内')
                        update=d.execute('INSERT INTO updates(task_id,user_id,percent,note,update_date,created_at) VALUES(?,?,?,?,?,?)',(tid,u['id'],pct,note,day,datetime.datetime.now().isoformat(timespec='seconds')))
                        status='已完成' if pct==100 else ('进行中' if pct>0 or task['status']=='已完成' else task['status'])
                        d.execute("UPDATE tasks SET progress=?,status=?,accepted_at=CASE WHEN ?='已完成' THEN accepted_at ELSE NULL END,accepted_by=CASE WHEN ?='已完成' THEN accepted_by ELSE NULL END WHERE id=?",(pct,status,status,status,tid))
                        if report_id:d.execute('UPDATE report_items SET submitted_update_id=?,submitted_at=? WHERE request_id=? AND task_id=? AND user_id=?',(update.lastrowid,int(time.time()),report_id,tid,u['id']))
                        for item in pending:d.execute('UPDATE report_items SET submitted_update_id=?,submitted_at=? WHERE request_id=? AND task_id=? AND user_id=?',(update.lastrowid,int(time.time()),item['request_id'],tid,u['id']))
                    return self.send({'ok':True})
                except Exception:return err('进度或日期无效')
            if not admin:return err('只有管理员可以修改任务',403)
            if 'assignees' in b or 'roles' in b:return err('请按开发人和验收人分组指定任务人员')
            try:title,description=task_validation.validate(b.get('title',task['title']),b.get('description',task['description']))
            except ValueError as exc:return err(str(exc))
            try:
                with connect() as d:
                    start=b.get('start_date',task['start_date']);end=b.get('end_date',task['end_date']);pct=max(0,min(100,int(b.get('progress',task['progress']))))
                    project_id=int(b.get('project_id',task['project_id']))
                    if not d.execute('SELECT 1 FROM projects WHERE id=?',(project_id,)).fetchone():return err('项目不存在')
                    default_module=task['module_id'] if project_id==task['project_id'] else None
                    module_id=b.get('module_id',default_module)
                    module_id=int(module_id) if module_id else None
                    if module_id and not d.execute('SELECT 1 FROM modules WHERE id=? AND project_id=?',(module_id,project_id)).fetchone():return err('模块不属于所选项目')
                    if end<start:return err('结束日期不能早于开始日期')
                    status=b.get('status',task['status'])
                    if status not in ('待开始','进行中','已完成'):return err('任务状态无效')
                    if pct==100:status='已完成'
                    d.execute("UPDATE tasks SET title=?,description=?,start_date=?,end_date=?,progress=?,status=?,project_id=?,module_id=?,accepted_at=CASE WHEN ?='已完成' THEN accepted_at ELSE NULL END,accepted_by=CASE WHEN ?='已完成' THEN accepted_by ELSE NULL END WHERE id=?",(title,description,start,end,pct,status,project_id,module_id,status,status,tid))
                    if pct!=task['progress'] or b.get('progress_updated'):
                        d.execute('INSERT INTO updates(task_id,user_id,percent,note,update_date,created_at) VALUES(?,?,?,?,?,?)',(tid,u['id'],pct,'管理员调整进度',datetime.date.today().isoformat(),datetime.datetime.now().isoformat(timespec='seconds')))
                    if 'developers' in b or 'reviewers' in b:
                        members=task_members(d,b,tid)
                        d.execute('DELETE FROM assignments WHERE task_id=?',(tid,))
                        for uid,role in members:d.execute('INSERT INTO assignments VALUES(?,?,?)',(tid,uid,role))
                return self.send({'ok':True})
            except Exception:return err('任务更新失败')
        return self.send({'error':'Not found'},404)

def create_tls_context(config):
    context=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version=ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(config['tls']['certfile'],config['tls']['keyfile'])
    return context

class HTTPSRedirectHandler(BaseHTTPRequestHandler):
    def log_message(self,*args):pass
    def do_GET(self):
        target=urlparse(self.path);path=app_path(self.path)
        self.send_response(302)
        self.send_header('Location',self.server.https_base_url+('/' if path=='/' else path)+(('?'+target.query) if target.query else ''))
        self.send_header('Cache-Control','no-store')
        self.send_header('Content-Length','0')
        self.end_headers()
    def do_POST(self):
        data=json.dumps({'error':'请使用 HTTPS 接口传输账号、密码和 Token'},ensure_ascii=False).encode()
        self.send_response(403);self.send_header('Content-Type','application/json; charset=utf-8')
        self.send_header('Content-Length',str(len(data)));self.end_headers();self.wfile.write(data)
    do_PUT=do_DELETE=do_PATCH=do_POST

if __name__=='__main__':
    parser = argparse.ArgumentParser(description='SQLite project management platform')
    parser.add_argument('--config', default=os.path.join(ROOT,'config.json'))
    parser.add_argument('--port', type=int, default=None)
    parser.add_argument('--open-browser', action='store_true')
    args = parser.parse_args()
    try:
        CONFIG=load_config(args.config)
        BASE_PATH=CONFIG['base_path']
        tls_context=create_tls_context(CONFIG)
        credential_crypto.private_key(CONFIG['login_encryption']['private_key_file'])
    except (OSError,ValueError,ssl.SSLError) as exc:
        raise SystemExit('Cannot load security configuration: '+str(exc)+'\nCheck TLS and login_encryption key paths in config.json.')
    init_db()
    server = None
    first_port=args.port if args.port is not None else CONFIG['port']
    if not 1<=first_port<=65535:raise SystemExit('Invalid HTTPS port')
    for port in range(first_port, min(first_port + 10, 65536)):
        try:
            server = ThreadingHTTPServer((CONFIG['host'], port), Handler)
            break
        except OSError as exc:
            if getattr(exc, 'winerror', None) == 10048 or exc.errno in (98, 48, 10048):
                continue
            raise SystemExit('Cannot start HTTP server: ' + str(exc))
    if server is None:
        raise SystemExit('Ports are occupied. Close the old server or use --port 8100.')
    server.socket=tls_context.wrap_socket(server.socket,server_side=True)
    hostname=CONFIG['host'] if CONFIG['host'] not in ('0.0.0.0','::') else 'localhost'
    local_origin='https://' + hostname + ':' + str(server.server_port)
    url=(CONFIG['base_origin']+BASE_PATH) if CONFIG['base_origin'] else (local_origin+BASE_PATH)
    redirect=None
    if CONFIG['http_redirect_port'] is not None:
        try:
            redirect=ThreadingHTTPServer((CONFIG['host'],CONFIG['http_redirect_port']),HTTPSRedirectHandler)
        except OSError as exc:
            server.server_close()
            raise SystemExit('Cannot bind HTTP redirect port: '+str(exc))
        redirect.https_base_url=url.rstrip('/')
        threading.Thread(target=redirect.serve_forever,daemon=True).start()
    print('DevHub: ' + url, flush=True)
    print('SQLite database: ' + DB, flush=True)
    print('Keep this window open. Press Ctrl+C to stop.', flush=True)
    print('Token lifetime: '+str(CONFIG['auth']['token_ttl_seconds'])+' seconds.',flush=True)
    if args.open_browser:
        threading.Timer(0.5, lambda: webbrowser.open(url)).start()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
        if redirect:
            redirect.shutdown();redirect.server_close()
