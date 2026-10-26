"""Menu read access is shared; account management and writes retain their rules."""
import unittest
import account_roles
import test_reporting as helpers
import test_weekly


class MenuAccessTests(unittest.TestCase):
    setUpClass=classmethod(helpers.ReportingTests.setUpClass.__func__)
    tearDownClass=classmethod(helpers.ReportingTests.tearDownClass.__func__)
    setUp=helpers.ReportingTests.setUp
    tearDown=helpers.ReportingTests.tearDown
    client=helpers.ReportingTests.client
    request=helpers.ReportingTests.request
    login=helpers.ReportingTests.login
    data=helpers.ReportingTests.data
    task=helpers.ReportingTests.task
    fixture=helpers.ReportingTests.fixture
    publish=helpers.ReportingTests.publish
    create_weekly=test_weekly.WeeklyTests.create_weekly

    def test_every_nonadmin_role_can_read_all_shared_menus(self):
        project,task=self.fixture();report=self.publish(project);weekly=self.create_weekly()
        for role in account_roles.ORDER[1:]:
            with self.subTest(role=role):
                username='menu_'+role
                status,user=self.request(self.admin,'/users',{'name':'菜单测试','username':username,'roles':[role],'password':'Secret123!'})
                self.assertEqual(status,200,user)
                client=self.login(username,'Secret123!')
                self.assertEqual(self.request(client,'/me')[1]['user']['menus'],list(account_roles.COMMON_MENUS))
                data=self.data(client)
                self.assertEqual(data['tasks'],[])
                summary=next(p for p in data['managed_projects'] if p['id']==project)
                self.assertEqual(summary['task_count'],1)
                self.assertTrue(data['weekly_requests']);self.assertTrue(data['report_requests'])
                for path in ('/todos','/bugs','/notifications',f"/weekly-requests/{weekly['id']}",f"/report-requests/{report['id']}",'/developer-availability?start=2030-01-01&end=2030-01-02'):
                    self.assertEqual(self.request(client,path)[0],200,path)
                for path in ('/users','/users/1','/projects','/tasks','/weekly-requests','/report-requests','/weekly-requests/export'):
                    self.assertEqual(self.request(client,path,{} if path!='/users' else None)[0],403,path)
                self.assertTrue(all(t['user_id']==user['id'] for t in self.request(client,'/todos')[1]['todos']))
        self.assertEqual(self.request(self.admin,'/me')[1]['user']['menus'],list(account_roles.COMMON_MENUS)+['users'])

    def test_membership_change_updates_menus_on_existing_tokens(self):
        self.assertEqual(self.request(self.admin,'/users/2',{'roles':['admin','dev']})[0],200)
        client=self.login('zhangsan')
        self.assertIn('users',self.request(client,'/me')[1]['user']['menus'])
        self.assertEqual(self.request(self.admin,'/users/2',{'roles':['project_manager','test']})[0],200)
        self.assertEqual(self.request(client,'/me')[1]['user']['menus'],list(account_roles.COMMON_MENUS))
        self.assertEqual(self.request(client,'/users')[0],403)
        self.assertEqual(self.request(client,'/developer-availability?start=2030-01-01&end=2030-01-02')[0],200)


if __name__=='__main__':unittest.main()
