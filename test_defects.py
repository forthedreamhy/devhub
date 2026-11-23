"""Project defect lifecycle and developer availability integration tests."""
import unittest
import defects
import test_reporting as helpers
import server


class DefectTests(unittest.TestCase):
    setUpClass=classmethod(helpers.ReportingTests.setUpClass.__func__)
    tearDownClass=classmethod(helpers.ReportingTests.tearDownClass.__func__)
    setUp=helpers.ReportingTests.setUp
    tearDown=helpers.ReportingTests.tearDown
    client=helpers.ReportingTests.client
    request=helpers.ReportingTests.request
    data=helpers.ReportingTests.data
    task=helpers.ReportingTests.task
    login=helpers.ReportingTests.login

    def fixture(self,developer=2):
        project=self.request(self.admin,'/projects',{'name':'缺陷项目'})[1]['id']
        module=self.request(self.admin,f'/projects/{project}/modules',{'name':'账号模块'})[1]['id']
        body={'project_id':project,'module_id':module,'title':'登录按钮异常','description':'点击登录后按钮状态异常。','severity':'严重','developers':[developer],'testers':[5]}
        status,result=self.request(self.login('zhaoliu'),'/bugs',body);self.assertEqual(status,200,result)
        return project,module,result['id'],body

    def test_roles_assignment_and_verification_workflow(self):
        project,module,bug,body=self.fixture();developer=self.login('zhangsan');tester=self.login('zhaoliu');other=self.login('lisi')
        self.assertEqual(self.request(other,f'/bugs/{bug}')[0],200)
        self.assertFalse(self.request(other,f'/bugs/{bug}')[1]['can_process'])
        self.assertEqual(self.request(other,f'/bugs/{bug}',{'status':'处理中'})[0],403)
        self.assertEqual(self.request(developer,f'/bugs/{bug}',{'title':'不允许改标题'})[0],403)
        self.assertEqual(self.request(developer,f'/bugs/{bug}/delete',{})[0],403)
        self.assertEqual(self.request(developer,f'/bugs/{bug}',{'status':'已关闭','resolution':'不能越权验收'})[0],403)
        self.assertEqual(self.request(developer,f'/bugs/{bug}',{'status':'处理中','resolution':'定位问题中'})[0],200)
        self.assertEqual(self.request(developer,f'/bugs/{bug}',{'status':'待验证','resolution':'已修复状态处理'})[0],200)
        todos=self.request(developer,'/todos')[1]['todos']
        self.assertTrue(next(item for item in todos if item['kind']=='bug')['done'])
        self.assertFalse(next(item for item in self.request(tester,'/todos')[1]['todos'] if item['kind']=='bug')['done'])
        self.assertEqual(self.request(tester,f'/bugs/{bug}',{'status':'已关闭','resolution':'验证通过'})[0],200)
        detail=self.request(self.admin,f'/bugs/{bug}')[1]
        self.assertEqual(detail['status'],'已关闭');self.assertEqual(len(detail['events']),4)
        self.assertTrue(next(item for item in self.request(tester,'/todos')[1]['todos'] if item['kind']=='bug')['done'])

    def test_validation_atomicity_and_project_scoping(self):
        project,module,bug,body=self.fixture()
        self.assertEqual(self.request(self.admin,'/bugs',{**body,'testers':[]})[0],200)
        self.assertEqual(self.request(self.admin,'/bugs',{**body,'title':'长'*51})[0],400)
        self.assertEqual(self.request(self.admin,'/bugs',{**body,'developers':[5]})[0],400)
        other_project=self.request(self.admin,'/projects',{'name':'另一个项目'})[1]['id']
        other_module=self.request(self.admin,f'/projects/{other_project}/modules',{'name':'模块'})[1]['id']
        self.assertEqual(self.request(self.admin,'/bugs',{**body,'module_id':other_module})[0],400)
        self.assertEqual(self.request(self.admin,f'/bugs/{bug}',{'title':'应回滚','developers':[5]})[0],400)
        self.assertEqual(self.request(self.admin,f'/bugs/{bug}')[1]['title'],body['title'])
        self.assertEqual(self.request(self.client(),'/bugs')[0],401)
        result=self.request(self.login('zhaoliu'),'/bugs')[1]
        self.assertEqual(result['bugs'][0]['project_id'],project)
        self.assertEqual({u['role'] for u in result['bug_users']},{'dev','test'})

    def test_reporter_can_register_and_edit_but_not_delete(self):
        project,module,bug,body=self.fixture()
        with server.connect() as db:db.execute("UPDATE users SET role='product' WHERE id=4")
        reporter=self.login('wangwu')
        status,created=self.request(reporter,'/bugs',{**body,'title':'需求人员登记'})
        self.assertEqual(status,200)
        self.assertEqual(self.request(reporter,f"/bugs/{created['id']}",{'description':'更新复现步骤'})[0],200)
        self.assertEqual(self.request(reporter,f"/bugs/{created['id']}",{'status':'已关闭','resolution':'尚未待验证'})[0],400)
        self.assertEqual(self.request(self.login('zhangsan'),f"/bugs/{created['id']}",{'status':'待验证','resolution':'已修复'})[0],200)
        self.assertEqual(self.request(reporter,f"/bugs/{created['id']}",{'status':'已关闭','resolution':'验证通过'})[0],200)
        self.assertEqual(self.request(reporter,f"/bugs/{created['id']}/delete",{})[0],403)

    def test_deletion_and_related_records(self):
        project,module,bug,body=self.fixture()
        self.assertEqual(self.request(self.admin,f'/modules/{module}/delete',{})[0],200)
        self.assertIsNone(self.request(self.admin,f'/bugs/{bug}')[1]['module_id'])
        self.assertEqual(self.request(self.admin,'/users/2/delete',{})[0],200)
        self.assertEqual([p['role'] for p in self.request(self.admin,f'/bugs/{bug}')[1]['assignees']],['测试人员'])
        self.assertEqual(self.request(self.admin,f'/bugs/{bug}/delete',{})[0],200)
        with server.connect() as db:
            self.assertFalse(db.execute('SELECT 1 FROM bug_events WHERE bug_id=?',(bug,)).fetchone())
            self.assertFalse(db.execute('SELECT 1 FROM bug_assignees WHERE bug_id=?',(bug,)).fetchone())
        status,new=self.request(self.admin,'/bugs',{**body,'module_id':None,'developers':[3]});self.assertEqual(status,200)
        deleted=self.request(self.admin,f'/projects/{project}/delete',{})[1]
        self.assertEqual(deleted['deleted_bugs'],1)
        self.assertEqual(self.request(self.admin,f"/bugs/{new['id']}")[0],404)

    def test_creator_defaults_and_unassigned_verifiers(self):
        project,module,bug,body=self.fixture()
        with server.connect() as db:db.execute("UPDATE users SET role='product' WHERE id=4")
        product=self.login('wangwu');developer=self.login('zhangsan')
        self.assertEqual(self.request(product,f'/bugs/{bug}',{'status':'已关闭','resolution':'提前验收'})[0],403)
        self.assertEqual(self.request(developer,f'/bugs/{bug}',{'status':'待验证','resolution':'已修复'})[0],200)
        self.assertTrue(self.request(product,f'/bugs/{bug}')[1]['can_close'])
        self.assertEqual(self.request(product,f'/bugs/{bug}',{'description':'越权修改'})[0],403)
        self.assertEqual(self.request(product,f'/bugs/{bug}',{'status':'已关闭','resolution':'验证通过'})[0],200)
        status,created=self.request(self.admin,'/bugs',{**body,'testers':[3]})
        self.assertEqual(status,200)
        people=self.request(self.admin,f"/bugs/{created['id']}")[1]['assignees']
        self.assertEqual([p['id'] for p in people if p['assignment_role']=='tester'],[1])
        self.assertEqual(self.request(developer,f"/bugs/{created['id']}",{'status':'待验证','resolution':'已修复'})[0],200)
        self.assertEqual(self.request(self.login('zhaoliu'),f"/bugs/{created['id']}",{'status':'已关闭','resolution':'测试验收通过'})[0],200)

    def test_text_limits_images_and_atomic_validation(self):
        project,module,bug,body=self.fixture()
        png='data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+jRZkAAAAASUVORK5CYII='
        image={'name':'截图.png','data_url':png}
        status,result=self.request(self.admin,'/bugs',{**body,'title':'题'*50,'description':'说'*300,'images':[image]})
        self.assertEqual(status,200,result);path=f"/bugs/{result['id']}"
        detail=self.request(self.admin,path)[1];self.assertEqual(detail['images'][0]['data_url'],png)
        image_id=detail['images'][0]['id']
        self.assertEqual(self.request(self.admin,path,{'images':[{'id':image_id}]})[0],200)
        for invalid in ({'description':'说'*301},{'title':'题'*51},{'severity':'阻塞'},{'images':[image]*6},{'images':[{'data_url':'data:image/svg+xml;base64,PHN2Zy8+'}]},{'images':[{'data_url':'data:image/png;base64,YmFk'}]},{'resolution':'说'*301}):
            self.assertEqual(self.request(self.admin,path,invalid)[0],400,invalid.keys())
        self.assertEqual(self.request(self.admin,path)[1]['images'][0]['id'],image_id)
        self.assertEqual(self.request(self.admin,f'/bugs/{bug}',{'images':[{'id':image_id}]})[0],400)
        self.assertEqual(self.request(self.login('zhangsan'),path,{'images':[]})[0],403)
        self.assertEqual(self.request(self.admin,path,{'images':[]})[0],200)
        self.assertEqual(self.request(self.admin,path)[1]['images'],[])

    def test_legacy_severity_and_verifier_migration(self):
        project,module,bug,body=self.fixture()
        with server.connect() as db:
            db.execute("UPDATE bugs SET severity='阻塞' WHERE id=?",(bug,))
            db.execute("UPDATE bug_assignees SET user_id=3 WHERE bug_id=? AND role='tester'",(bug,))
            defects.init_schema(db)
        detail=self.request(self.admin,f'/bugs/{bug}')[1]
        self.assertEqual(detail['severity'],'严重')
        self.assertEqual([p['id'] for p in detail['assignees'] if p['assignment_role']=='tester'],[5])

    def test_availability_date_overlap_and_work_types(self):
        with server.connect() as db:db.execute('DELETE FROM tasks')
        project,module,bug,body=self.fixture(developer=3)
        first=self.task(2,project)['id'];second=self.task(3,project)['id'];completed=self.task(4,project)['id']
        with server.connect() as db:
            db.execute("UPDATE tasks SET start_date='2030-03-10',end_date='2030-03-15' WHERE id=?",(first,))
            db.execute("UPDATE tasks SET start_date='2030-03-17',end_date='2030-03-20' WHERE id=?",(second,))
            db.execute("UPDATE tasks SET start_date='2030-03-10',end_date='2030-03-20',status='已完成',progress=100 WHERE id=?",(completed,))
            db.execute("INSERT INTO assignments VALUES(?,3,'验收人')",(first,))
        base='/developer-availability?start=2030-03-15&end=2030-03-16'
        self.assertEqual(self.request(self.login('zhangsan'),base)[0],200)
        self.assertEqual(self.request(self.admin,'/developer-availability?start=2030-03-20&end=2030-03-01')[0],400)
        result=self.request(self.admin,base+'&include_bugs=0')[1]
        self.assertEqual({u['id'] for u in result['developers']},{3,4})
        self.assertEqual((result['total_count'],result['busy_count']),(3,1))
        with_bugs=self.request(self.admin,base+'&include_bugs=1')[1]
        self.assertEqual([u['id'] for u in with_bugs['developers']],[4])
        all_rows=self.request(self.admin,base+'&include_bugs=1&only_idle=0')[1]['developers']
        self.assertEqual(next(u for u in all_rows if u['id']==3)['unplanned_bug_count'],1)
        self.assertEqual(self.request(self.login('lisi'),f'/bugs/{bug}',{'status':'待验证','resolution':'研发已完成'})[0],200)
        self.assertEqual({u['id'] for u in self.request(self.admin,base+'&include_bugs=1')[1]['developers']},{3,4})

    def test_overdue_unfinished_work_is_not_idle(self):
        with server.connect() as db:db.execute('DELETE FROM tasks')
        project,module,bug,body=self.fixture(developer=3)
        task=self.task(2,project)['id']
        with server.connect() as db:
            db.execute("UPDATE tasks SET start_date='2000-01-01',end_date='2000-01-02' WHERE id=?",(task,))
            db.execute("UPDATE bugs SET due_date='2000-01-02' WHERE id=?",(bug,))
        result=self.request(self.admin,'/developer-availability?start=2030-01-01&end=2030-01-07&include_bugs=1')[1]
        self.assertEqual([u['id'] for u in result['developers']],[4])


if __name__=='__main__':unittest.main()
