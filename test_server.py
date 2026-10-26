"""Integration checks run only against a temporary SQLite database."""
import datetime
import hashlib
import http.cookiejar
import json
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
import ssl
import time
from pathlib import Path

import server
import credential_crypto
import test_seed


class PlatformTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.key_dir=tempfile.TemporaryDirectory()
        cls.crypto_key=str(Path(cls.key_dir.name)/'login.pem')
        credential_crypto.generate_key(cls.crypto_key)

    @classmethod
    def tearDownClass(cls):cls.key_dir.cleanup()

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.original_db = server.DB
        self.original_config = server.CONFIG
        server.CONFIG = {'auth': {'token_ttl_seconds': 7200},'login_encryption':{'private_key_file':self.crypto_key,'challenge_ttl_seconds':120}}
        server.DB = str(Path(self.temp.name) / 'test.db')
        server.init_db()
        test_seed.seed_demo_data()
        with server.connect() as db:
            db.execute("UPDATE projects SET name='测试项目' WHERE name='默认项目'")
        self.http = server.ThreadingHTTPServer(('127.0.0.1', 0), server.Handler)
        self.thread = threading.Thread(target=self.http.serve_forever, daemon=True)
        self.thread.start()
        self.base = 'http://127.0.0.1:' + str(self.http.server_port)
        self.admin = self.client()
        self.assertEqual(self.request(self.admin, '/login', {'username': 'admin', 'password': 'admin123'})[0], 200)

    def tearDown(self):
        self.http.shutdown()
        self.http.server_close()
        self.thread.join()
        server.DB = self.original_db
        server.CONFIG = self.original_config
        self.temp.cleanup()

    def client(self):
        return urllib.request.build_opener(urllib.request.ProxyHandler({}), urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))

    def request(self, client, path, data=None):
        if data is not None and not getattr(client,'plaintext',False):
            if path in ('/login','/account/change-password') and 'ciphertext' not in data:
                status,challenge=self.request(client,'/auth/public-key')
                self.assertEqual(status,200)
                data=credential_crypto.encrypt_for_test(challenge,data)
            elif path.startswith('/users') and data.get('password'):
                status,challenge=self.request(client,'/auth/public-key')
                self.assertEqual(status,200)
                data={**data,'encrypted_password':credential_crypto.encrypt_for_test(challenge,{'password':data['password']})}
                data.pop('password')
        headers={'Content-Type': 'application/json'}
        if getattr(client,'auth_token',None):headers['Authorization']='Bearer '+client.auth_token
        req = urllib.request.Request(self.base + '/api' + path, data=None if data is None else json.dumps(data).encode(), headers=headers)
        try:
            response = client.open(req, timeout=5)
        except urllib.error.HTTPError as exc:
            response = exc
        with response:
            result=json.load(response)
            if path=='/login' and response.status==200:client.auth_token=result['token']
            if path=='/logout' and response.status==200:client.auth_token=None
            return response.status, result

    def data(self, client=None):
        status, result = self.request(client or self.admin, '/data')
        self.assertEqual(status, 200)
        return result

    def create_user(self, role='dev', username='new_user'):
        status, result = self.request(self.admin, '/users', {'username': username, 'name': '新成员', 'password': 'Secret123!', 'role': role})
        self.assertEqual(status, 200, result)
        return result['id']

    def task(self, uid, project=None):
        project = project or self.data()['projects'][0]['id']
        modules = [module for module in self.data()['modules'] if module['project_id']==project]
        module = modules[0]['id'] if modules else self.request(self.admin, '/projects/' + str(project) + '/modules', {'name':'基础模块'})[1]['id']
        today = datetime.date.today().isoformat()
        status, result = self.request(self.admin, '/tasks', {'title': '权限测试任务', 'project_id': project, 'module_id':module, 'start_date': today, 'end_date': today, 'developers': [uid], 'reviewers': []})
        self.assertEqual(status, 200, result)
        return next(t for t in self.data()['tasks'] if t['title'] == '权限测试任务')

    def login_user(self, username='new_user', password='Secret123!'):
        client = self.client()
        self.assertEqual(self.request(client, '/login', {'username': username, 'password': password})[0], 200)
        return client

    def test_fixed_roles_and_server_permissions(self):
        for role in ('dev', 'product', 'test'):
            with self.subTest(role=role):
                uid = self.create_user(role, 'role_' + role)
                client = self.login_user('role_' + role)
                self.assertEqual(self.request(client, '/users')[0], 403)
                self.assertEqual(self.request(client, '/users', {})[0], 403)
                self.assertEqual(self.request(client, '/users/1', {'role': 'dev'})[0], 403)
                self.assertEqual(self.request(client, '/users/1/delete', {})[0], 403)
                self.assertEqual(self.request(client, '/projects', {'name': '禁止'})[0], 403)
                self.assertEqual(self.request(client, '/projects/1/delete', {})[0], 403)
                self.assertEqual(self.request(client, '/projects/1/modules', {'name': '禁止'})[0], 403)
                self.assertEqual(self.request(client, '/modules/1', {'name': '禁止'})[0], 403)
                self.assertEqual(self.request(client, '/modules/1/delete', {})[0], 403)
                self.assertEqual(self.request(client, '/tasks', {})[0], 403)
                self.assertEqual(self.request(client, '/tasks/1/delete', {})[0], 403)
                self.assertEqual(self.request(client, '/tasks/1/updates', {'percent': 100})[0], 403)
                self.assertEqual(self.data(client)['tasks'], [])
                task = self.task(uid)
                visible = self.data(client)
                self.assertEqual([t['id'] for t in visible['tasks']], [task['id']])
                self.assertTrue(all(any(a['id'] == uid for a in t['assignees']) for t in visible['tasks']))
                self.assertEqual(self.request(client, '/tasks/' + str(task['id']) + '/updates', {'percent': 25, 'note': '完成设计', 'update_date': datetime.date.today().isoformat()})[0], 200)

    def test_token_expiry_logout_and_hashed_storage(self):
        client=self.client()
        self.assertEqual(self.request(client,'/data')[0],401)
        server.CONFIG['auth']['token_ttl_seconds']=90
        status,result=self.request(client,'/login',{'username':'admin','password':'admin123'})
        self.assertEqual(status,200)
        self.assertEqual(result['expires_in'],90)
        self.assertLessEqual(abs(result['expires_at']-int(time.time())-90),1)
        token=result['token']
        self.assertGreaterEqual(len(token),43)
        with server.connect() as db:
            stored=db.execute('SELECT token_hash FROM auth_tokens WHERE token_hash=?',(hashlib.sha256(token.encode()).hexdigest(),)).fetchone()
            self.assertTrue(stored)
            self.assertNotEqual(stored['token_hash'],token)
            db.execute('UPDATE auth_tokens SET expires_at=? WHERE token_hash=?',(int(time.time())-1,stored['token_hash']))
        self.assertEqual(self.request(client,'/data')[0],401)
        self.assertEqual(self.request(client,'/me')[0],401)
        self.request(client,'/login',{'username':'admin','password':'admin123'})
        token=client.auth_token
        self.assertEqual(self.request(client,'/logout',{})[0],200)
        client.auth_token=token
        self.assertEqual(self.request(client,'/data')[0],401)
        client.auth_token='tampered-token'
        self.assertEqual(self.request(client,'/data')[0],401)

    def test_password_hash_and_legacy_upgrade(self):
        hashed=server.password_hash('example-password')
        self.assertTrue(hashed.startswith('scrypt$16384$8$5$'))
        self.assertNotEqual(hashed,server.password_hash('example-password'))
        self.assertTrue(server.password_matches('example-password',hashed))
        self.assertFalse(server.password_matches('incorrect',hashed))
        salt=b'0123456789abcdef'
        old=salt.hex()+':'+hashlib.scrypt(b'admin123',salt=salt,n=2**14,r=8,p=1).hex()
        with server.connect() as db:db.execute('UPDATE users SET password_hash=? WHERE id=1',(old,))
        self.assertEqual(self.request(self.client(),'/login',{'username':'admin','password':'admin123'})[0],200)
        with server.connect() as db:
            upgraded=db.execute('SELECT password_hash FROM users WHERE id=1').fetchone()[0]
        self.assertTrue(upgraded.startswith('scrypt$'))
        self.assertTrue(server.password_matches('admin123',upgraded))

    def test_https_transport_and_redirect(self):
        from generate_dev_cert import generate
        from app_config import load_config
        cert,key=generate(Path(self.temp.name)/'certs')
        config_path=Path(self.temp.name)/'config.json'
        config_path.write_text(json.dumps({'port':8443,'http_redirect_port':8000,'auth':{'token_ttl_seconds':123},'tls':{'certfile':str(cert),'keyfile':str(key)}}))
        config=load_config(config_path)
        self.assertEqual(config['auth']['token_ttl_seconds'],123)
        https=server.ThreadingHTTPServer(('127.0.0.1',0),server.Handler)
        https.socket=server.create_tls_context(config).wrap_socket(https.socket,server_side=True)
        worker=threading.Thread(target=https.serve_forever,daemon=True);worker.start()
        redirect=server.ThreadingHTTPServer(('127.0.0.1',0),server.HTTPSRedirectHandler)
        redirect.https_origin='https://127.0.0.1:'+str(https.server_port)
        redirect_worker=threading.Thread(target=redirect.serve_forever,daemon=True);redirect_worker.start()
        try:
            context=ssl.create_default_context(cafile=str(cert))
            client=urllib.request.build_opener(urllib.request.ProxyHandler({}),urllib.request.HTTPSHandler(context=context))
            with client.open('http://127.0.0.1:'+str(redirect.server_port)+'/',timeout=5) as response:
                self.assertTrue(response.url.startswith('https://'))
                self.assertEqual(response.status,200)
            with client.open(redirect.https_origin+'/api/auth/public-key',timeout=5) as response:challenge=json.load(response)
            body=json.dumps(credential_crypto.encrypt_for_test(challenge,{'username':'admin','password':'admin123'})).encode()
            with client.open(urllib.request.Request(redirect.https_origin+'/api/login',data=body,headers={'Content-Type':'application/json'}),timeout=5) as response:
                self.assertIn('token',json.load(response))
            with self.assertRaises(urllib.error.HTTPError) as error:
                client.open(urllib.request.Request('http://127.0.0.1:'+str(redirect.server_port)+'/api/login',data=body),timeout=5)
            self.assertEqual(error.exception.code,403)
        finally:
            redirect.shutdown();redirect.server_close();redirect_worker.join()
            https.shutdown();https.server_close();worker.join()
        config_path.write_text(json.dumps({'auth':{'token_ttl_seconds':0},'tls':{'certfile':str(cert),'keyfile':str(key)}}))
        with self.assertRaises(ValueError):load_config(config_path)

    def test_account_edit_reset_and_delete(self):
        uid = self.create_user()
        client = self.login_user()
        self.assertEqual(self.request(self.admin, '/users/' + str(uid), {'username': 'renamed_user', 'name': '新姓名', 'role': 'test', 'password': 'NewPass123!'})[0], 200)
        self.assertEqual(self.request(client, '/data')[0], 401)
        self.assertEqual(self.request(self.client(), '/login', {'username': 'renamed_user', 'password': 'Secret123!'})[0], 401)
        client = self.login_user('renamed_user', 'NewPass123!')
        self.assertEqual(self.data(client)['user']['role'], 'test')
        self.assertEqual(self.request(self.admin, '/users/' + str(uid) + '/delete', {})[0], 200)
        self.assertEqual(self.request(client, '/data')[0], 401)
        self.assertNotIn(uid, [u['id'] for u in self.data()['users']])
        self.assertEqual(self.request(self.client(), '/login', {'username': 'renamed_user', 'password': 'NewPass123!'})[0], 401)

    def test_account_validation_and_admin_protection(self):
        self.assertEqual(self.request(self.admin, '/users', {'username': 'invalid', 'name': '姓名', 'role': 'owner', 'password': 'Secret123!'})[0], 400)
        self.create_user()
        self.assertEqual(self.request(self.admin, '/users', {'username': 'new_user', 'name': '姓名', 'role': 'dev', 'password': 'Secret123!'})[0], 409)
        self.assertEqual(self.request(self.admin, '/users/1/delete', {})[0], 400)
        self.assertEqual(self.request(self.admin, '/users/1', {'role': 'dev'})[0], 400)
        self.assertEqual(self.request(self.admin, '/users', {'username': 'weakpass', 'name': '姓名', 'role': 'dev', 'password': '123'})[0], 400)
        self.assertFalse(any('password_hash' in u for u in self.data()['users']))

    def test_role_changes_take_effect_in_existing_sessions(self):
        uid = self.create_user('admin')
        client = self.login_user()
        self.assertEqual(self.request(client, '/users')[0], 200)
        self.assertEqual(self.request(self.admin, '/users/' + str(uid), {'role': 'product'})[0], 200)
        self.assertEqual(self.request(client, '/users')[0], 403)
        self.assertEqual(self.request(client, '/tasks/1/delete', {})[0], 403)

    def test_projects_and_task_movement(self):
        uid = self.create_user()
        status, created = self.request(self.admin, '/projects', {'name': '新项目', 'description': '项目说明'})
        self.assertEqual(status, 200)
        self.assertEqual(self.request(self.admin, '/projects', {'name': '新项目'})[0], 409)
        task = self.task(uid, created['id'])
        self.assertEqual(task['project_id'], created['id'])
        self.assertEqual([p['id'] for p in self.data(self.login_user())['projects']], [created['id']])
        self.assertEqual(self.request(self.admin, '/projects/' + str(created['id']), {'name': '修改后的项目'})[0], 200)
        old_project = next(p['id'] for p in self.data()['projects'] if p['id'] != created['id'])
        self.assertEqual(self.request(self.admin, '/tasks/' + str(task['id']), {'project_id': old_project})[0], 200)
        self.assertEqual(next(t for t in self.data()['tasks'] if t['id'] == task['id'])['project_id'], old_project)

    def test_progress_metadata_and_task_delete_cascade(self):
        uid = self.create_user()
        task = self.task(uid)
        path = '/tasks/' + str(task['id'])
        self.assertEqual(self.request(self.login_user(), path + '/updates', {'percent': 40, 'note': '很长的进展说明' * 30, 'update_date': datetime.date.today().isoformat()})[0], 200)
        updated = next(t for t in self.data()['tasks'] if t['id'] == task['id'])
        self.assertEqual(updated['progress'], 40)
        self.assertTrue(updated['progress_updated_at'])
        self.assertEqual(updated['progress_note'], '很长的进展说明' * 30)
        self.assertEqual(self.request(self.admin, path, {'progress': 70})[0], 200)
        self.assertEqual(next(t for t in self.data()['tasks'] if t['id'] == task['id'])['progress_note'], '管理员调整进度')
        self.assertEqual(self.request(self.admin, path + '/delete', {})[0], 200)
        with server.connect() as db:
            self.assertEqual(db.execute('SELECT COUNT(*) FROM assignments WHERE task_id=?', (task['id'],)).fetchone()[0], 0)
            self.assertEqual(db.execute('SELECT COUNT(*) FROM updates WHERE task_id=?', (task['id'],)).fetchone()[0], 0)

    def test_project_delete_is_atomic_and_cascades(self):
        uid = self.create_user()
        project = self.request(self.admin, '/projects', {'name': '待删除项目'})[1]['id']
        module = self.request(self.admin, '/projects/' + str(project) + '/modules', {'name': '模块'})[1]['id']
        first = self.task(uid, project)['id']
        second = self.task(uid, project)['id']
        for tid in (first, second):
            self.assertEqual(self.request(self.admin, '/tasks/' + str(tid), {'module_id': module})[0], 200)
            self.assertEqual(self.request(self.admin, '/tasks/' + str(tid) + '/updates', {'percent': 30, 'note': '待删除记录'})[0], 200)
        unaffected = {t['id'] for t in self.data()['tasks'] if t['project_id'] != project}
        path = '/projects/' + str(project) + '/delete'
        # Force the final statement to fail, proving task deletions roll back too.
        with server.connect() as db:
            db.execute("CREATE TRIGGER block_project_delete BEFORE DELETE ON projects BEGIN SELECT RAISE(ABORT,'test rollback'); END")
        self.assertEqual(self.request(self.admin, path, {})[0], 409)
        with server.connect() as db:
            self.assertEqual(db.execute('SELECT COUNT(*) FROM tasks WHERE project_id=?', (project,)).fetchone()[0], 2)
            self.assertEqual(db.execute('SELECT COUNT(*) FROM assignments WHERE task_id IN (?,?)', (first, second)).fetchone()[0], 2)
            self.assertEqual(db.execute('SELECT COUNT(*) FROM updates WHERE task_id IN (?,?)', (first, second)).fetchone()[0], 2)
            self.assertTrue(db.execute('SELECT 1 FROM modules WHERE id=?', (module,)).fetchone())
            db.execute('DROP TRIGGER block_project_delete')
        status, result = self.request(self.admin, path, {})
        self.assertEqual(status, 200)
        self.assertEqual(result['deleted_tasks'], 2)
        with server.connect() as db:
            self.assertFalse(db.execute('SELECT 1 FROM projects WHERE id=?', (project,)).fetchone())
            self.assertFalse(db.execute('SELECT 1 FROM modules WHERE project_id=?', (project,)).fetchone())
            self.assertEqual(db.execute('SELECT COUNT(*) FROM assignments WHERE task_id IN (?,?)', (first, second)).fetchone()[0], 0)
            self.assertEqual(db.execute('SELECT COUNT(*) FROM updates WHERE task_id IN (?,?)', (first, second)).fetchone()[0], 0)
        self.assertEqual({t['id'] for t in self.data()['tasks']}, unaffected)
        self.assertEqual(self.request(self.admin, path, {})[0], 404)
        empty = self.request(self.admin, '/projects', {'name': '空项目'})[1]['id']
        self.assertEqual(self.request(self.admin, '/projects/' + str(empty) + '/delete', {})[1]['deleted_tasks'], 0)

    def test_project_modules_and_task_validation(self):
        uid = self.create_user()
        first_project = self.data()['projects'][0]['id']
        second_project = self.request(self.admin, '/projects', {'name': '另一个项目'})[1]['id']
        path = '/projects/' + str(first_project) + '/modules'
        status, result = self.request(self.admin, path, {'name': '账号模块', 'description': '模块说明'})
        self.assertEqual(status, 200)
        first_module = result['id']
        second_module = self.request(self.admin, path, {'name': '订单模块'})[1]['id']
        self.assertNotEqual(first_module, second_module)
        self.assertEqual(self.request(self.admin, path, {'name': '账号模块'})[0], 409)
        other_module = self.request(self.admin, '/projects/' + str(second_project) + '/modules', {'name': '账号模块'})[1]['id']
        self.assertEqual(self.request(self.admin, '/modules/' + str(first_module), {'name': '用户模块', 'description': '已修改'})[0], 200)
        task = self.task(uid, first_project)
        task_path = '/tasks/' + str(task['id'])
        self.assertEqual(self.request(self.admin, task_path, {'module_id': other_module})[0], 400)
        self.assertEqual(self.request(self.admin, task_path, {'module_id': first_module})[0], 200)
        client = self.login_user()
        self.assertEqual({m['id'] for m in self.data(client)['modules']}, {first_module, second_module})
        self.assertEqual(self.request(client, task_path + '/updates', {'percent': 10, 'note': '保留进度'})[0], 200)
        self.assertEqual(self.request(self.admin, '/modules/' + str(first_module) + '/delete', {})[0], 200)
        updated = next(t for t in self.data()['tasks'] if t['id'] == task['id'])
        self.assertIsNone(updated['module_id'])
        self.assertEqual(updated['progress_note'], '保留进度')
        self.assertEqual(self.request(self.admin, task_path, {'module_id': second_module})[0], 200)
        self.assertEqual(self.request(self.admin, task_path, {'project_id': second_project})[0], 200)
        moved = next(t for t in self.data()['tasks'] if t['id'] == task['id'])
        self.assertIsNone(moved['module_id'])
        self.assertEqual(moved['project_id'], second_project)

    def test_deleted_account_retains_progress_history(self):
        uid = self.create_user()
        task = self.task(uid)
        self.request(self.login_user(), '/tasks/' + str(task['id']) + '/updates', {'percent': 20, 'note': '保留的历史说明', 'update_date': datetime.date.today().isoformat()})
        self.assertEqual(self.request(self.admin, '/users/' + str(uid) + '/delete', {})[0], 200)
        updated = next(t for t in self.data()['tasks'] if t['id'] == task['id'])
        self.assertEqual(updated['assignees'], [])
        self.assertEqual(updated['updates'][0]['name'], '新成员')
        self.assertEqual(updated['progress_note'], '保留的历史说明')
        self.assertEqual(self.request(self.admin, '/tasks/' + str(task['id']), {'developers': [uid]})[0], 400)

    def test_developers_and_reviewers_both_allow_multiple_members(self):
        developer = self.create_user()
        reviewer = self.create_user('test', 'review_user')
        project = self.data()['projects'][0]['id']
        module = self.request(self.admin, '/projects/' + str(project) + '/modules', {'name':'双组模块'})[1]['id']
        today = datetime.date.today().isoformat()
        payload = {'title':'多选任务','project_id':project,'module_id':module,'start_date':today,'end_date':today,'developers':[developer,2,developer],'reviewers':[reviewer,developer]}
        self.assertEqual(self.request(self.admin, '/tasks', payload)[0], 200)
        task = next(t for t in self.data()['tasks'] if t['title']=='多选任务')
        self.assertEqual({(a['id'],a['role']) for a in task['assignees']}, {(developer,'开发人'),(2,'开发人'),(reviewer,'验收人'),(developer,'验收人')})
        self.assertEqual(len(task['assignees']), 4)
        path='/tasks/'+str(task['id'])
        for client in (self.login_user(), self.login_user('review_user')):
            self.assertIn(task['id'],[t['id'] for t in self.data(client)['tasks']])
            self.assertEqual(self.request(client,path+'/updates',{'percent':20,'note':'分组成员提交'})[0],200)
        self.assertEqual(self.request(self.admin,path,{'developers':[2],'reviewers':[reviewer]})[0],200)
        saved=next(t for t in self.data()['tasks'] if t['id']==task['id'])
        self.assertEqual({(a['id'],a['role']) for a in saved['assignees']},{(2,'开发人'),(reviewer,'验收人')})
        self.assertEqual(self.request(self.admin,path,{'developers':[],'reviewers':[]})[0],400)
        self.assertEqual(len(next(t for t in self.data()['tasks'] if t['id']==task['id'])['assignees']),2)
        self.assertEqual(self.request(self.admin,path,{'developers':'invalid'})[0],400)
        self.assertEqual(self.request(self.admin,path,{'roles':{'2':'前端'},'assignees':[2]})[0],400)

    def test_new_task_requires_real_project_and_selected_module(self):
        uid=self.create_user()
        project=self.data()['projects'][0]['id']
        today=datetime.date.today().isoformat()
        payload={'title':'选择项目模块','project_id':project,'start_date':today,'end_date':today,'developers':[uid],'reviewers':[]}
        self.assertEqual(self.request(self.admin,'/tasks',payload)[0],400)
        module=self.request(self.admin,'/projects/'+str(project)+'/modules',{'name':'必选模块'})[1]['id']
        payload['module_id']=module
        self.assertEqual(self.request(self.admin,'/tasks',payload)[0],200)
        default=self.request(self.admin,'/projects',{'name':'默认项目'})[1]['id']
        default_module=self.request(self.admin,'/projects/'+str(default)+'/modules',{'name':'模块'})[1]['id']
        payload.update(project_id=default,module_id=default_module)
        self.assertEqual(self.request(self.admin,'/tasks',payload)[0],400)

    def test_migration_is_idempotent(self):
        with server.connect() as db:
            db.execute("UPDATE users SET role='member' WHERE username IN ('zhangsan','zhaoliu')")
        before = len(self.data()['tasks'])
        server.init_db()
        server.init_db()
        after = self.data()
        self.assertEqual(len(after['tasks']), before)
        roles = {u['username']: u['role'] for u in after['users']}
        self.assertEqual(roles['zhangsan'], 'dev')
        self.assertEqual(roles['zhaoliu'], 'test')
        self.assertTrue(all(t['project_id'] for t in after['tasks']))

    def test_legacy_schema_upgrade_preserves_records(self):
        current_db = server.DB
        server.DB = str(Path(self.temp.name) / 'legacy.db')
        try:
            with server.connect() as db:
                db.executescript('''
                    CREATE TABLE users(id INTEGER PRIMARY KEY,username TEXT UNIQUE NOT NULL,name TEXT NOT NULL,role TEXT NOT NULL,password_hash TEXT NOT NULL);
                    CREATE TABLE tasks(id INTEGER PRIMARY KEY,title TEXT NOT NULL,description TEXT DEFAULT '',status TEXT NOT NULL DEFAULT '进行中',start_date TEXT NOT NULL,end_date TEXT NOT NULL,progress INTEGER NOT NULL DEFAULT 0,created_at TEXT NOT NULL);
                    CREATE TABLE assignments(task_id INTEGER REFERENCES tasks(id) ON DELETE CASCADE,user_id INTEGER REFERENCES users(id),role TEXT NOT NULL,PRIMARY KEY(task_id,user_id));
                    CREATE TABLE updates(id INTEGER PRIMARY KEY,task_id INTEGER REFERENCES tasks(id) ON DELETE CASCADE,user_id INTEGER REFERENCES users(id),percent INTEGER NOT NULL,note TEXT NOT NULL,update_date TEXT NOT NULL,created_at TEXT NOT NULL);
                    INSERT INTO users VALUES(7,'legacy','原成员','member','existing-hash');
                    INSERT INTO tasks VALUES(9,'已有任务','保留说明','进行中','2026-10-01','2026-11-01',35,'2026-10-01');
                    INSERT INTO assignments VALUES(9,7,'测试');
                    INSERT INTO updates VALUES(11,9,7,35,'原有进度','2026-10-25','2026-10-25');
                ''')
            server.init_db()
            server.init_db()
            with server.connect() as db:
                self.assertEqual(db.execute('SELECT COUNT(*) FROM tasks').fetchone()[0], 1)
                task = db.execute('SELECT * FROM tasks WHERE id=9').fetchone()
                self.assertEqual(task['progress'], 35)
                self.assertTrue(task['project_id'])
                self.assertIsNone(task['module_id'])
                self.assertEqual(db.execute('SELECT role FROM users WHERE id=7').fetchone()[0], 'test')
                self.assertEqual(db.execute('SELECT role FROM assignments WHERE user_id=7').fetchone()[0], '验收人')
                db.execute("INSERT INTO assignments VALUES(9,7,'开发人')")
                self.assertEqual(db.execute('SELECT COUNT(*) FROM assignments WHERE task_id=9 AND user_id=7').fetchone()[0],2)
                self.assertEqual(db.execute('SELECT note FROM updates WHERE id=11').fetchone()[0], '原有进度')
        finally:
            server.DB = current_db


if __name__ == '__main__':
    unittest.main()
