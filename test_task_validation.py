"""Create/edit text boundaries and allow-list enforcement through the API."""
import unittest
import server
import task_validation
import test_reporting as helpers


class TaskTextTests(unittest.TestCase):
    setUpClass=classmethod(helpers.ReportingTests.setUpClass.__func__)
    tearDownClass=classmethod(helpers.ReportingTests.tearDownClass.__func__)
    setUp=helpers.ReportingTests.setUp
    tearDown=helpers.ReportingTests.tearDown
    client=helpers.ReportingTests.client
    request=helpers.ReportingTests.request
    login=helpers.ReportingTests.login
    data=helpers.ReportingTests.data
    task=helpers.ReportingTests.task

    def test_create_edit_and_atomic_rejection(self):
        task=self.task(2);tid=task['id']
        body={'project_id':task['project_id'],'module_id':task['module_id'],'start_date':task['start_date'],'end_date':task['end_date'],'developers':[2],'reviewers':[],'title':'任务-A_9','description':'中文Abc09-_.,@*+#&，。、\\/[]【】'}
        self.assertEqual(self.request(self.admin,'/tasks',body)[0],200)
        self.assertEqual(self.request(self.admin,f'/tasks/{tid}',{'title':'名'*50,'description':'说'*500})[0],200)
        before=self.data()['tasks']
        invalid=[{'title':''},{'title':None},{'title':99},{'title':'名'*51},{'title':'包含 空格'},{'title':'末尾\n'},{'title':'引号"'},{'title':'emoji😀'},{'title':'名称.1'},
                 {'description':'说'*501},{'description':None},{'description':[]},{'description':'空 格'},{'description':'换\n行'},{'description':'冒号：'},{'description':'半角:'},{'description':'括号()'},{'description':'引号"'},{'description':'等号='},{'description':'emoji😀'}]
        for bad in invalid:
            with self.subTest(bad=bad):
                self.assertEqual(self.request(self.admin,'/tasks',{**body,**bad})[0],400)
                self.assertEqual(self.request(self.admin,f'/tasks/{tid}',{**bad,'progress':99,'developers':[3]})[0],400)
        self.assertEqual(self.data()['tasks'],before)
        # Optional description can be cleared; unrelated task edits still work.
        self.assertEqual(self.request(self.admin,f'/tasks/{tid}',{'description':''})[0],200)
        self.assertEqual(self.request(self.admin,f'/tasks/{tid}',{'progress':41})[0],200)
        # Progress reporting is independent of task metadata restrictions.
        self.assertEqual(self.request(self.login('zhangsan'),f'/tasks/{tid}/updates',{'percent':42,'note':'进度说明: 可包含空格和换行\n仍可汇报'})[0],200)

    def test_allowed_characters(self):
        allowed='-_.,@*+#&，。、\\/[]【】'
        for char in allowed:
            self.assertEqual(task_validation.validate('研发ABC_01-测试','说明'+char)[1],'说明'+char)
        self.assertEqual(task_validation.validate('〇㐀繁體中文',''),('〇㐀繁體中文',''))
        for text in ('a\n','a\r','a\t','a\u00a0','a\u200b','a\0','a😀'):
            with self.subTest(text=text):
                with self.assertRaises(ValueError):task_validation.validate(text,'')
                with self.assertRaises(ValueError):task_validation.validate('有效任务',text)


if __name__=='__main__':unittest.main()
