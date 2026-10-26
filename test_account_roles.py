"""Multiple roles combine privileges and participate in role-based workflows."""
import datetime
import time
import unittest
import account_roles
import server
import test_reporting as helpers


class AccountRolesTests(unittest.TestCase):
    setUpClass=classmethod(helpers.ReportingTests.setUpClass.__func__)
    tearDownClass=classmethod(helpers.ReportingTests.tearDownClass.__func__)
    setUp=helpers.ReportingTests.setUp
    tearDown=helpers.ReportingTests.tearDown
    client=helpers.ReportingTests.client
    request=helpers.ReportingTests.request
    login=helpers.ReportingTests.login
    data=helpers.ReportingTests.data
    task=helpers.ReportingTests.task

    def create(self,roles,username='hybrid'):
        status,result=self.request(self.admin,'/users',{'username':username,'name':'多角色人员','roles':roles,'password':'Secret123!'})
        self.assertEqual(status,200,result)
        return result['id'],self.login(username,'Secret123!')

    def weekly(self):
        return self.request(self.admin,'/weekly-requests',{'title':'研发周报','week_start':'2026-10-26','week_end':'2026-11-01','due_at':datetime.datetime.fromtimestamp(time.time()+3600,datetime.timezone.utc).isoformat()})[1]

    def test_create_edit_and_immediate_permissions(self):
        uid,client=self.create(['test','dev','dev'])
        self.assertEqual(self.request(client,'/me')[1]['user']['roles'],['dev','test'])
        self.assertEqual(self.request(client,'/data?task_scope=all')[0],200)
        self.assertEqual(self.request(client,'/users')[0],403)
        self.assertEqual(self.request(self.admin,f'/users/{uid}',{'roles':['admin','dev','test']})[0],200)
        self.assertEqual(self.request(client,'/users')[0],200)
        self.assertEqual(self.request(client,'/data')[1]['task_scope'],'all')
        self.assertEqual(self.request(client,f'/users/{uid}',{'roles':['dev','test']})[0],400)
        self.assertEqual(self.request(self.admin,f'/users/{uid}',{'roles':['product','test']})[0],200)
        self.assertEqual(self.request(client,'/users')[0],403)
        self.assertEqual(self.request(client,'/data?task_scope=all')[0],403)
        self.assertEqual(self.request(client,'/me')[1]['user']['roles'],['product','test'])
        # Updates that omit role fields retain every selected role.
        self.assertEqual(self.request(self.admin,f'/users/{uid}',{'name':'仅修改姓名'})[0],200)
        self.assertEqual(self.request(client,'/me')[1]['user']['roles'],['product','test'])

    def test_invalid_roles_are_atomic_and_legacy_api_remains_valid(self):
        uid,client=self.create(['dev','test'])
        for roles in ([],None,'dev',['unknown'],[True],[{}]):
            self.assertEqual(self.request(self.admin,f'/users/{uid}',{'roles':roles,'name':'不能保存'})[0],400)
            self.assertEqual(self.request(self.admin,'/users',{'username':'bad_user','name':'坏参数','roles':roles,'password':'Secret123!'})[0],400)
        self.assertEqual(self.request(client,'/me')[1]['user']['name'],'多角色人员')
        self.assertEqual(self.request(self.admin,f'/users/{uid}',{'role':'test'})[0],200)
        self.assertEqual(self.request(client,'/me')[1]['user']['roles'],['test'])
        server.init_db();server.init_db()
        self.assertEqual(self.request(client,'/me')[1]['user']['roles'],['test'])

    def test_weekly_and_availability_use_membership_once(self):
        uid,client=self.create(['admin','dev','test'])
        report=self.weekly();self.assertEqual(report['recipient_count'],4)
        detail=self.request(self.admin,f"/weekly-requests/{report['id']}")[1]
        self.assertEqual(sum(e['user_id']==uid for e in detail['entries']),1)
        self.assertEqual(len(self.request(client,'/notifications')[1]['weekly_notifications']),1)
        result=self.request(self.admin,'/developer-availability?start=2030-01-01&end=2030-01-02&only_idle=0')[1]
        self.assertEqual(sum(u['id']==uid for u in result['developers']),1)
        self.assertEqual(self.request(self.admin,f'/users/{uid}',{'roles':['test','product']})[0],200)
        self.assertEqual(self.weekly()['recipient_count'],3)
        self.assertNotIn(uid,[u['id'] for u in self.request(self.admin,'/developer-availability?start=2030-01-01&end=2030-01-02&only_idle=0')[1]['developers']])

    def test_hybrid_can_be_developer_and_tester_for_same_bug(self):
        uid,client=self.create(['dev','test'])
        project=self.request(self.admin,'/projects',{'name':'多角色缺陷项目'})[1]['id']
        status,result=self.request(self.admin,'/bugs',{'project_id':project,'title':'缺陷','description':'复现问题','severity':'一般','developers':[uid],'testers':[uid]})
        self.assertEqual(status,200,result);bug=result['id']
        candidates=self.request(client,'/bugs')[1]['bug_users']
        self.assertEqual(next(u for u in candidates if u['id']==uid)['roles'],['dev','test'])
        todos=[t for t in self.request(client,'/todos')[1]['todos'] if t['kind']=='bug']
        self.assertEqual(len(todos),1);self.assertFalse(todos[0]['done'])
        self.assertEqual(self.request(client,f'/bugs/{bug}',{'status':'待验证','resolution':'已修复'})[0],200)
        self.assertFalse(next(t for t in self.request(client,'/todos')[1]['todos'] if t['kind']=='bug')['done'])
        self.assertEqual(self.request(client,f'/bugs/{bug}',{'status':'已关闭','resolution':'已测试通过'})[0],200)
        self.assertTrue(next(t for t in self.request(client,'/todos')[1]['todos'] if t['kind']=='bug')['done'])
        # Removing tester role takes effect in the same active session.
        self.assertEqual(self.request(self.admin,f'/users/{uid}',{'roles':['dev']})[0],200)
        self.assertFalse(self.request(client,f'/bugs/{bug}')[1]['can_close'])

    def test_migration_preserves_multi_roles_and_deleted_account_sessions(self):
        uid,client=self.create(['dev','test'])
        server.init_db();server.init_db()
        self.assertEqual(self.request(client,'/me')[1]['user']['roles'],['dev','test'])
        with server.connect() as db:
            self.assertEqual(account_roles.roles(db,1),['admin'])
            self.assertEqual(account_roles.roles(db,2),['dev'])
        self.assertEqual(self.request(self.admin,f'/users/{uid}/delete',{})[0],200)
        self.assertEqual(self.request(client,'/data')[0],401)
        self.assertNotIn(uid,[u['id'] for u in self.request(self.admin,'/users')[1]['users']])

    def test_manager_roles_have_shared_menus_without_admin_actions(self):
        uid,client=self.create(['project_manager','dev_manager'])
        self.assertEqual(self.request(client,'/me')[1]['user']['roles'],['project_manager','dev_manager'])
        self.assertEqual(self.request(client,'/data')[1]['task_scope'],'mine')
        for path in ('/users','/data?task_scope=all'):
            self.assertEqual(self.request(client,path)[0],403)
        for path in ('/users','/projects','/tasks','/weekly-requests','/report-requests'):
            self.assertEqual(self.request(client,path,{})[0],403)
        task=self.task(uid)
        self.assertEqual([t['id'] for t in self.data(client)['tasks']],[task['id']])
        self.assertEqual(self.request(client,f"/tasks/{task['id']}/updates",{'percent':20,'note':'处理进度'})[0],200)
        self.assertEqual(self.weekly()['recipient_count'],3)
        self.assertEqual(self.request(self.admin,f'/users/{uid}',{'roles':['project_manager','dev_manager','dev']})[0],200)
        self.assertEqual(self.request(client,'/data?task_scope=all')[0],200)
        self.assertEqual(self.weekly()['recipient_count'],4)
        self.assertEqual(self.request(self.admin,f'/users/{uid}',{'roles':list(account_roles.ORDER)})[0],200)
        self.assertEqual(self.request(client,'/me')[1]['user']['roles'],list(account_roles.ORDER))

    def test_four_role_membership_table_upgrades_losslessly(self):
        uid,client=self.create(['dev','test'])
        with server.connect() as db:
            before=[tuple(r) for r in db.execute('SELECT * FROM user_roles ORDER BY user_id,role')]
            db.execute('DROP TRIGGER user_roles_insert');db.execute('DROP TRIGGER user_roles_primary_update')
            db.execute('ALTER TABLE user_roles RENAME TO old_roles')
            db.execute("CREATE TABLE user_roles(user_id INTEGER REFERENCES users(id) ON DELETE CASCADE,role TEXT CHECK(role IN ('admin','dev','product','test')),PRIMARY KEY(user_id,role))")
            db.execute('INSERT INTO user_roles SELECT * FROM old_roles');db.execute('DROP TABLE old_roles')
        server.init_db();server.init_db()
        with server.connect() as db:self.assertEqual([tuple(r) for r in db.execute('SELECT * FROM user_roles ORDER BY user_id,role')],before)
        self.assertEqual(self.request(self.admin,f'/users/{uid}',{'roles':['project_manager','dev_manager','dev','test']})[0],200)
        self.assertEqual(len(self.request(client,'/me')[1]['user']['roles']),4)


if __name__=='__main__':unittest.main()
