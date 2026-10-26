"""First-run admin provisioning and mandatory password-change enforcement."""
import json
from pathlib import Path
import tempfile
import threading
import unittest

import server
from app_config import load_config
import test_reporting as helpers
import test_server


class BootstrapTests(unittest.TestCase):
    setUpClass=classmethod(test_server.PlatformTests.setUpClass.__func__)
    tearDownClass=classmethod(test_server.PlatformTests.tearDownClass.__func__)
    tearDown=helpers.ReportingTests.tearDown
    client=helpers.ReportingTests.client
    request=helpers.ReportingTests.request

    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.original_db=server.DB;self.original_config=server.CONFIG
        server.DB=str(Path(self.temp.name)/'fresh.db')
        server.CONFIG={'bootstrap_admin':{'username':'root_dev','name':'初始管理员'},'auth':{'token_ttl_seconds':7200},'login_encryption':{'private_key_file':self.crypto_key,'challenge_ttl_seconds':120}}
        server.init_db()
        self.http=server.ThreadingHTTPServer(('127.0.0.1',0),server.Handler)
        self.thread=threading.Thread(target=self.http.serve_forever,daemon=True);self.thread.start()
        self.base='http://127.0.0.1:'+str(self.http.server_port)

    def login(self,password='root_dev'):
        client=self.client();status,result=self.request(client,'/login',{'username':'root_dev','password':password})
        self.assertEqual(status,200,result)
        return client,result

    def test_config_provisioning_and_restart_never_reset_account(self):
        with server.connect() as db:
            row=dict(db.execute('SELECT * FROM users').fetchone())
            self.assertEqual(db.execute('SELECT COUNT(*) FROM users').fetchone()[0],1)
            self.assertEqual(db.execute('SELECT COUNT(*) FROM tasks').fetchone()[0],0)
            self.assertEqual(row['name'],'初始管理员')
            self.assertEqual(row['must_change_password'],1)
            self.assertNotEqual(row['password_hash'],'root_dev')
            self.assertTrue(server.password_matches('root_dev',row['password_hash']))
        server.CONFIG['bootstrap_admin']['username']='different_admin'
        server.init_db();server.init_db()
        with server.connect() as db:self.assertEqual(dict(db.execute('SELECT * FROM users').fetchone()),row)

    def test_forced_change_cannot_be_bypassed_and_revokes_all_tokens(self):
        client,login=self.login();other,_=self.login()
        self.assertTrue(login['must_change_password']);self.assertTrue(login['user']['must_change_password'])
        self.assertTrue(self.request(client,'/me')[1]['user']['must_change_password'])
        for path in ('/data','/users','/todos','/bugs','/notifications','/weekly-requests/1','/developer-availability?start=2026-10-26&end=2026-11-01'):
            status,error=self.request(client,path)
            self.assertEqual(status,403,path);self.assertEqual(error['code'],'PASSWORD_CHANGE_REQUIRED')
        for path in ('/projects','/tasks','/bugs','/weekly-requests','/weekly-requests/export','/users/1','/users/1/delete'):
            self.assertEqual(self.request(client,path,{})[1]['code'],'PASSWORD_CHANGE_REQUIRED',path)
        for current,new,confirmation in [('root_dev','weak','weak'),('wrong','NewSecret123!','NewSecret123!'),('root_dev','NewSecret123!','OtherSecret123!')]:
            self.assertEqual(self.request(client,'/account/change-password',{'current_password':current,'new_password':new,'confirm_password':confirmation})[0],400)
        self.assertEqual(self.request(client,'/data')[0],403)
        self.assertEqual(self.request(client,'/account/change-password',{'current_password':'root_dev','new_password':'NewSecret123!','confirm_password':'NewSecret123!'})[0],200)
        self.assertEqual(self.request(client,'/data')[0],401);self.assertEqual(self.request(other,'/data')[0],401)
        self.assertEqual(self.request(self.client(),'/login',{'username':'root_dev','password':'root_dev'})[0],401)
        client,result=self.login('NewSecret123!');self.assertFalse(result['must_change_password'])
        self.assertEqual(self.request(client,'/data')[0],200)
        server.init_db()
        self.assertFalse(self.request(client,'/me')[1]['user']['must_change_password'])

    def test_legacy_database_upgrade_preserves_credentials(self):
        with server.connect() as db:
            db.execute('UPDATE users SET password_hash=?,must_change_password=0',(server.password_hash('Existing123!'),))
            db.execute('ALTER TABLE users DROP COLUMN must_change_password')
        server.init_db();server.init_db()
        client,result=self.login('Existing123!')
        self.assertFalse(result['must_change_password']);self.assertEqual(self.request(client,'/data')[0],200)

    def test_config_validation_and_default(self):
        path=Path(self.temp.name)/'config.json'
        base={'tls':{'certfile':'cert.pem','keyfile':'key.pem'}}
        path.write_text(json.dumps(base),encoding='utf-8')
        self.assertEqual(load_config(path)['bootstrap_admin']['username'],'admin')
        for settings in ({'username':''},{'username':'a b'},{'username':'x'*41},{'username':None},{'username':'ok_name','name':' '},False):
            path.write_text(json.dumps({**base,'bootstrap_admin':settings}),encoding='utf-8')
            with self.assertRaises(ValueError):load_config(path)
        with server.connect() as db:db.execute('DELETE FROM users')
        server.CONFIG.pop('bootstrap_admin');server.init_db()
        with server.connect() as db:
            row=db.execute('SELECT * FROM users').fetchone()
            self.assertEqual(row['username'],'admin');self.assertTrue(server.password_matches('admin',row['password_hash']))


if __name__=='__main__':unittest.main()
