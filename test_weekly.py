"""Weekly report and unified to-do permissions, using isolated databases."""
import datetime
import time
import unittest
import test_reporting as helpers


class WeeklyTests(unittest.TestCase):
    setUpClass=classmethod(helpers.ReportingTests.setUpClass.__func__)
    tearDownClass=classmethod(helpers.ReportingTests.tearDownClass.__func__)
    setUp=helpers.ReportingTests.setUp
    tearDown=helpers.ReportingTests.tearDown
    client=helpers.ReportingTests.client
    request=helpers.ReportingTests.request
    data=helpers.ReportingTests.data
    task=helpers.ReportingTests.task
    login=helpers.ReportingTests.login
    fixture=helpers.ReportingTests.fixture
    publish=helpers.ReportingTests.publish
    notices=helpers.ReportingTests.notices

    def create_weekly(self):
        due=datetime.datetime.fromtimestamp(time.time()+3600,datetime.timezone.utc).isoformat()
        status,result=self.request(self.admin,'/weekly-requests',{'title':'本周研发周报','week_start':'2026-10-19','week_end':'2026-10-25','due_at':due,'note':'本周完成事项与下周计划'})
        self.assertEqual(status,200,result)
        return result

    def test_distribution_and_permissions(self):
        result=self.create_weekly();self.assertEqual(result['recipient_count'],3)
        for username in ('zhangsan','lisi','wangwu'):
            client=self.login(username)
            notifications=self.notices(client)['weekly_notifications']
            self.assertEqual([n['id'] for n in notifications],[result['id']])
            self.assertIsNone(notifications[0]['submitted_at'])
            self.assertEqual(self.request(client,'/weekly-requests',{})[0],403)
            self.assertEqual(self.request(client,'/weekly-requests/'+str(result['id']))[0],200)
        outsider=self.login('zhaoliu')
        self.assertEqual(self.notices(outsider)['weekly_notifications'],[])
        self.assertEqual(self.request(outsider,'/weekly-requests/'+str(result['id'])+'/submit',{'completed_work':'不允许','next_plan':'不允许'})[0],403)
        detail=self.request(self.admin,'/weekly-requests/'+str(result['id']))[1]
        self.assertEqual({e['username'] for e in detail['entries']},{'zhangsan','lisi','wangwu'})
        self.assertEqual(self.request(self.client(),'/todos')[0],401)

    def test_submission_and_unified_todos(self):
        weekly=self.create_weekly();project,task=self.fixture();report=self.publish(project)
        client=self.login('zhangsan')
        items=self.request(client,'/todos')[1]['todos']
        self.assertEqual({item['kind'] for item in items},{'dev_task','weekly','progress_report'})
        self.assertTrue(all(item['user_id']==2 for item in items))
        path='/weekly-requests/'+str(weekly['id'])
        self.assertEqual(self.request(client,path+'/submit',{'completed_work':'','next_plan':'计划'})[0],400)
        self.assertEqual(self.request(client,path+'/read',{})[0],200)
        self.assertEqual(self.request(client,path+'/submit',{'completed_work':'完成用户中心','next_plan':'继续联调','issues':'待确认接口','user_id':3})[0],200)
        detail=self.request(self.admin,path)[1]
        first=next(e for e in detail['entries'] if e['user_id']==2)
        other=next(e for e in detail['entries'] if e['user_id']==3)
        self.assertEqual(first['completed_work'],'完成用户中心')
        self.assertIsNotNone(first['submitted_at']);self.assertIsNone(other['submitted_at'])
        todos=self.request(client,'/todos')[1]['todos']
        self.assertTrue(next(item for item in todos if item['kind']=='weekly')['done'])
        self.assertFalse(next(item for item in todos if item['kind']=='progress_report')['done'])
        summary=self.notices(self.admin)['weekly_requests'][0]
        self.assertEqual((summary['submitted_count'],summary['pending_count']),(1,2))
        self.assertEqual(self.request(client,'/tasks/'+str(task)+'/updates',{'percent':40,'note':'本轮任务进度'})[0],200)
        todos=self.request(client,'/todos')[1]['todos']
        self.assertTrue(next(item for item in todos if item['kind']=='progress_report')['done'])
        self.assertFalse(next(item for item in todos if item['kind']=='dev_task' and item['task_id']==task)['done'])

    def test_overdue_edit_and_deleted_account(self):
        import server
        result=self.create_weekly();request_id=result['id'];client=self.login('zhangsan')
        with server.connect() as db:db.execute('UPDATE weekly_requests SET due_at=? WHERE id=?',(int(time.time())-10,request_id))
        todo=next(item for item in self.request(client,'/todos')[1]['todos'] if item['kind']=='weekly')
        self.assertEqual(todo['status'],'已逾期')
        path='/weekly-requests/'+str(request_id)+'/submit'
        self.assertEqual(self.request(client,path,{'completed_work':'补交完成事项','next_plan':'后续计划'})[0],200)
        first_time=self.notices(client)['weekly_notifications'][0]['submitted_at']
        self.assertEqual(self.request(client,path,{'completed_work':'已修改','next_plan':'计划已修改'})[0],200)
        entry=self.notices(client)['weekly_notifications'][0]
        self.assertEqual(entry['submitted_at'],first_time)
        self.assertEqual(entry['completed_work'],'已修改')
        self.assertEqual(self.request(self.admin,'/users/3/delete',{})[0],200)
        summary=self.notices(self.admin)['weekly_requests'][0]
        self.assertEqual((summary['required_count'],summary['submitted_count'],summary['overdue_count']),(2,1,1))
        self.assertTrue(all(item['user_id']!=3 for item in self.request(self.admin,'/todos')[1]['todos']))

    def test_admin_todo_visibility_and_invalid_dates(self):
        result=self.create_weekly()
        items=self.request(self.admin,'/todos')[1]['todos']
        self.assertEqual({item['user_id'] for item in items if item['kind']=='weekly'},{2,3,4})
        due=datetime.datetime.fromtimestamp(time.time()+3600,datetime.timezone.utc).isoformat()
        self.assertEqual(self.request(self.admin,'/weekly-requests',{'title':'错误周期','week_start':'2026-10-25','week_end':'2026-10-19','due_at':due})[0],400)
        self.assertEqual(len(self.notices(self.admin)['weekly_requests']),1)
        self.assertEqual(self.request(self.admin,'/weekly-requests/'+str(result['id'])+'/submit',{'completed_work':'不能代填','next_plan':'不能代填'})[0],403)

    def test_single_content_field_and_legacy_migration(self):
        import server,weekly
        result=self.create_weekly();client=self.login('zhangsan')
        path='/weekly-requests/'+str(result['id'])+'/submit'
        self.assertEqual(self.request(client,path,{'content':'   '})[0],400)
        self.assertEqual(self.request(client,path,{'content':'本周完成接口联调。'})[0],200)
        self.assertEqual(self.notices(client)['weekly_notifications'][0]['content'],'本周完成接口联调。')
        with server.connect() as db:
            db.execute('ALTER TABLE weekly_entries DROP COLUMN content')
            db.execute('UPDATE weekly_entries SET completed_work=?,next_plan=?,issues=? WHERE request_id=? AND user_id=2',('历史完成事项','历史计划','历史风险',result['id']))
            weekly.init_schema(db)
            migrated=db.execute('SELECT content FROM weekly_entries WHERE request_id=? AND user_id=2',(result['id'],)).fetchone()[0]
            self.assertIn('历史完成事项',migrated);self.assertIn('历史计划',migrated);self.assertIn('历史风险',migrated)
            weekly.init_schema(db)
            self.assertEqual(db.execute('SELECT content FROM weekly_entries WHERE request_id=? AND user_id=2',(result['id'],)).fetchone()[0],migrated)


if __name__=='__main__':unittest.main()
