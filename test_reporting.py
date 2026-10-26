"""Reporting integration tests use a reusable seed and isolated SQLite files."""
import datetime
import shutil
import tempfile
import threading
import time
import unittest
import urllib.request
from pathlib import Path

import reporting
import server
import credential_crypto
import test_seed
import test_server as helpers


class ReportingTests(unittest.TestCase):
    client=helpers.PlatformTests.client
    request=helpers.PlatformTests.request
    data=helpers.PlatformTests.data
    task=helpers.PlatformTests.task

    @classmethod
    def setUpClass(cls):
        cls.seed_dir=tempfile.TemporaryDirectory()
        cls.seed=Path(cls.seed_dir.name)/'seed.db'
        cls.crypto_key=str(Path(cls.seed_dir.name)/'login.pem')
        credential_crypto.generate_key(cls.crypto_key)
        original=server.DB
        try:
            server.DB=str(cls.seed)
            server.init_db()
            test_seed.seed_demo_data()
            with server.connect() as db:db.execute("UPDATE projects SET name='测试项目' WHERE name='默认项目'")
        finally:server.DB=original

    @classmethod
    def tearDownClass(cls):cls.seed_dir.cleanup()

    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.original_db=server.DB
        self.original_config=server.CONFIG
        server.CONFIG={'auth':{'token_ttl_seconds':7200},'login_encryption':{'private_key_file':self.crypto_key,'challenge_ttl_seconds':120}}
        server.DB=str(Path(self.temp.name)/'test.db')
        shutil.copyfile(self.seed,server.DB)
        self.http=server.ThreadingHTTPServer(('127.0.0.1',0),server.Handler)
        self.thread=threading.Thread(target=self.http.serve_forever,daemon=True);self.thread.start()
        self.base='http://127.0.0.1:'+str(self.http.server_port)
        self.admin=self.login('admin','admin123')

    def tearDown(self):
        self.http.shutdown();self.http.server_close();self.thread.join()
        server.DB=self.original_db
        server.CONFIG=self.original_config
        self.temp.cleanup()

    def login(self,username,password='123456'):
        client=self.client()
        self.assertEqual(self.request(client,'/login',{'username':username,'password':password})[0],200)
        return client

    def fixture(self):
        project=self.request(self.admin,'/projects',{'name':'汇报项目'})[1]['id']
        task=self.task(2,project)
        self.assertEqual(self.request(self.admin,'/tasks/'+str(task['id']),{'developers':[2,3],'reviewers':[2]})[0],200)
        return project,task['id']

    def publish(self,project=None,starts=None,due=None):
        now=int(time.time())
        def iso(value):return datetime.datetime.fromtimestamp(value,datetime.timezone.utc).isoformat()
        status,result=self.request(self.admin,'/report-requests',{'title':'本轮进度汇报','project_id':project,'starts_at':iso(starts if starts is not None else now-60),'due_at':iso(due if due is not None else now+3600),'note':'说明阻塞问题'})
        self.assertEqual(status,200,result)
        return result

    def notices(self,client):
        status,result=self.request(client,'/notifications')
        self.assertEqual(status,200)
        return result

    def test_project_scope_deduplication_and_permissions(self):
        project,task=self.fixture();published=self.publish(project)
        self.assertEqual(published['recipient_count'],2)
        self.assertEqual(published['required_count'],2) # Same person in both roles counts once.
        developer=self.login('zhangsan');reviewer=self.login('lisi');outsider=self.login('wangwu')
        for client in (developer,reviewer):
            notice=self.notices(client)['notifications'][0]
            self.assertEqual([item['task_id'] for item in notice['items']],[task])
            self.assertEqual(notice['pending_count'],1)
        self.assertEqual(self.notices(outsider)['notifications'],[])
        self.assertEqual(self.request(outsider,'/report-requests/'+str(published['id'])+'/read',{})[0],404)
        self.assertEqual(self.request(developer,'/report-requests',{})[0],403)
        self.assertEqual(self.request(developer,'/report-requests/'+str(published['id']))[0],200)
        self.assertEqual(self.request(self.client(),'/notifications')[0],401)
        self.assertEqual(self.request(self.admin,'/report-requests',{'starts_at':'invalid','due_at':'invalid'})[0],400)

    def test_all_projects_reaches_every_active_user(self):
        project,task=self.fixture();published=self.publish()
        self.assertEqual(published['recipient_count'],5)
        with server.connect() as db:
            expected=db.execute('SELECT COUNT(*) FROM (SELECT DISTINCT task_id,user_id FROM assignments)').fetchone()[0]
        self.assertEqual(published['required_count'],expected)
        for name,password in [('admin','admin123'),('zhangsan','123456'),('lisi','123456'),('wangwu','123456'),('zhaoliu','123456')]:
            notice=self.notices(self.login(name,password))['notifications'][0]
            self.assertEqual(notice['id'],published['id'])
            self.assertIsNone(notice['read_at'])
        admin_notice=self.notices(self.admin)['notifications'][0]
        self.assertEqual(admin_notice['required_count'],0)

    def test_individual_completion_and_task_timestamp_reminders(self):
        project,tid=self.fixture();published=self.publish(project)
        first=self.login('zhangsan');second=self.login('lisi');path='/tasks/'+str(tid)
        stale=next(t for t in self.data(first)['tasks'] if t['id']==tid)
        self.assertTrue(stale['report_reminders'][0]['maintenance_stale'])
        # A maintenance record older than publication also needs a reminder.
        with server.connect() as db:
            db.execute('INSERT INTO updates(task_id,user_id,percent,note,update_date,created_at) VALUES(?,?,?,?,?,?)',(tid,2,0,'旧记录','2000-01-01','2000-01-01T00:00:00'))
        self.assertTrue(next(t for t in self.data(first)['tasks'] if t['id']==tid)['report_reminders'][0]['maintenance_stale'])
        # An administrator cannot complete someone else's reporting item.
        self.assertEqual(self.request(self.admin,path+'/updates',{'percent':10,'note':'管理员调整'})[0],200)
        self.assertEqual(self.notices(first)['notifications'][0]['pending_count'],1)
        self.assertEqual(self.request(first,path+'/updates',{'percent':30,'note':'个人当前进度'})[0],200)
        self.assertEqual(self.notices(first)['notifications'][0]['pending_count'],0)
        self.assertEqual(next(t for t in self.data(first)['tasks'] if t['id']==tid)['report_reminders'],[])
        other=next(t for t in self.data(second)['tasks'] if t['id']==tid)
        self.assertFalse(other['report_reminders'][0]['maintenance_stale'])
        self.assertEqual(other['report_reminders'][0]['pending_names'],['李四'])
        self.assertEqual(self.request(second,path+'/updates',{'percent':40,'note':'另一位成员的进度','report_request_id':published['id']})[0],200)
        detail=self.request(self.admin,'/report-requests/'+str(published['id']))[1]
        self.assertEqual((detail['submitted_count'],detail['required_count']),(2,2))

    def test_window_late_reporting_and_multiple_rounds(self):
        project,tid=self.fixture();now=int(time.time());future=self.publish(project,now+3600,now+7200)
        client=self.login('zhangsan');path='/tasks/'+str(tid)+'/updates'
        self.assertEqual(self.request(client,path,{'percent':20,'note':'提前提交','report_request_id':future['id']})[0],400)
        with server.connect() as db:
            db.execute('UPDATE report_requests SET starts_at=?,due_at=? WHERE id=?',(now-120,now-60,future['id']))
            db.execute("UPDATE tasks SET start_date='2000-01-01',end_date='2000-01-02' WHERE id=?",(tid,))
        second=self.publish(project)
        self.assertEqual(self.request(client,path,{'percent':20,'note':''})[0],400)
        self.assertEqual(self.request(client,path,{'percent':55,'note':'补报当前进度'})[0],200)
        notices=self.notices(client)['notifications']
        self.assertTrue(all(n['submitted_count']==1 for n in notices))
        self.assertEqual(next(n for n in notices if n['id']==future['id'])['late_count'],1)
        other=self.login('lisi')
        reminder=next(t for t in self.data(other)['tasks'] if t['id']==tid)['report_reminders']
        self.assertTrue(any(r['overdue'] for r in reminder))

    def test_read_mark_and_project_delete_remain_scoped(self):
        project,tid=self.fixture();published=self.publish(project);client=self.login('zhangsan')
        self.assertEqual(self.request(client,'/report-requests/'+str(published['id'])+'/read',{})[0],200)
        self.assertIsNotNone(self.notices(client)['notifications'][0]['read_at'])
        self.assertEqual(self.notices(client)['notifications'][0]['pending_count'],1)
        self.assertEqual(self.request(self.admin,'/projects/'+str(project)+'/delete',{})[0],200)
        notice=self.notices(client)['notifications'][0]
        self.assertEqual(notice['scope'],'project')
        self.assertEqual(notice['scope_name'],'汇报项目')
        self.assertEqual(notice['items'],[])
        self.assertEqual(notice['pending_count'],0)

    def test_public_favicon_files_and_timezones(self):
        client=urllib.request.build_opener(urllib.request.ProxyHandler({}))
        for path,content_type in [('/favicon.ico?v=3','image/x-icon'),('/favicon.svg?v=3','image/svg+xml')]:
            with client.open(self.base+path,timeout=5) as response:
                self.assertEqual(response.status,200)
                self.assertEqual(response.headers.get_content_type(),content_type)
                data=response.read()
                self.assertTrue(data.startswith(b'\x00\x00\x01\x00') if 'ico?' in path else b'<svg' in data)
        self.assertEqual(reporting.parse_time('2026-10-26T08:00:00+08:00'),reporting.parse_time('2026-10-26T00:00:00Z'))


if __name__=='__main__':unittest.main()
