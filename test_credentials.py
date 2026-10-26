"""Encrypted credential protocol, scopes and role permission regression."""
import base64
import json
import shutil
import subprocess
import time
import unittest
from pathlib import Path
import credential_crypto
import test_reporting as helpers


class CredentialTests(unittest.TestCase):
    setUpClass=classmethod(helpers.ReportingTests.setUpClass.__func__)
    tearDownClass=classmethod(helpers.ReportingTests.tearDownClass.__func__)
    setUp=helpers.ReportingTests.setUp
    tearDown=helpers.ReportingTests.tearDown
    client=helpers.ReportingTests.client
    request=helpers.ReportingTests.request
    data=helpers.ReportingTests.data
    task=helpers.ReportingTests.task
    login=helpers.ReportingTests.login

    def envelope(self,payload):
        challenge=self.request(self.client(),'/auth/public-key')[1]
        return credential_crypto.encrypt_for_test(challenge,payload)

    def test_plaintext_rejected_and_ciphertext_one_use(self):
        client=self.client();client.plaintext=True
        credentials={'username':'admin','password':'admin123'}
        self.assertEqual(self.request(client,'/login',credentials)[0],400)
        envelope=self.envelope(credentials)
        self.assertNotIn('password',envelope);self.assertNotIn('username',envelope)
        self.assertEqual(self.request(client,'/login',envelope)[0],200)
        self.assertEqual(self.request(client,'/login',envelope)[0],400)
        self.assertNotEqual(envelope['ciphertext'],self.envelope(credentials)['ciphertext'])

    def test_expired_and_tampered_ciphertext_rejected(self):
        import server
        client=self.client();client.plaintext=True
        expired=self.envelope({'username':'admin','password':'admin123'})
        with server.connect() as db:db.execute('UPDATE credential_challenges SET expires_at=? WHERE id=?',(int(time.time())-1,expired['challenge_id']))
        self.assertEqual(self.request(client,'/login',expired)[0],400)
        tampered=self.envelope({'username':'admin','password':'admin123'})
        raw=bytearray(base64.b64decode(tampered['ciphertext']));raw[-1]^=1
        tampered['ciphertext']=base64.b64encode(raw).decode()
        self.assertEqual(self.request(client,'/login',tampered)[0],400)
        self.assertEqual(self.request(client,'/login',tampered)[0],400)

    def test_encrypted_password_reset_and_token_revocation(self):
        member=self.login('zhangsan')
        self.admin.plaintext=True
        self.assertEqual(self.request(self.admin,'/users/2',{'password':'Updated123!'})[0],400)
        self.admin.plaintext=False
        self.assertEqual(self.request(self.admin,'/users/2',{'password':'Updated123!'})[0],200)
        self.assertEqual(self.request(member,'/data')[0],401)
        self.assertEqual(self.request(self.client(),'/login',{'username':'zhangsan','password':'Updated123!'})[0],200)

    def test_task_scope_is_read_only_for_unassigned_developers(self):
        developer=self.login('zhangsan')
        own=self.request(developer,'/data')[1]
        self.assertEqual(own['task_scope'],'mine')
        self.assertTrue(all(any(a['id']==2 for a in task['assignees']) for task in own['tasks']))
        all_data=self.request(developer,'/data?task_scope=all')[1]
        other=next(t for t in all_data['tasks'] if not any(a['id']==2 for a in t['assignees']))
        self.assertEqual(all_data['task_scope'],'all')
        self.assertEqual(self.request(developer,'/tasks/'+str(other['id'])+'/updates',{'percent':99,'note':'禁止修改他人任务'})[0],403)
        self.assertEqual(self.request(developer,'/tasks/'+str(other['id'])+'/delete',{})[0],403)
        self.assertTrue(all(item['user_id']==2 for item in self.request(developer,'/todos')[1]['todos']))
        self.assertEqual(self.data()['task_scope'],'all')
        self.assertEqual(self.request(self.admin,'/data?task_scope=mine')[1]['tasks'],[])
        self.assertEqual(self.request(self.login('zhaoliu'),'/data?task_scope=all')[0],403)
        self.assertEqual(self.request(developer,'/data?task_scope=invalid')[0],400)

    def test_browser_webcrypto_interoperates_with_server(self):
        node=shutil.which('node')
        if not node:
            candidate=Path.home()/'.cache/codex-runtimes/codex-primary-runtime/dependencies/node/bin/node.exe'
            node=str(candidate) if candidate.exists() else None
        if not node:self.skipTest('Node runtime unavailable')
        challenge=self.request(self.client(),'/auth/public-key')[1]
        source="""const fs=require('fs'),vm=require('vm');const input=JSON.parse(fs.readFileSync(0,'utf8'));
        const context={window:{},crypto:require('node:crypto').webcrypto,TextEncoder,Uint8Array,atob,btoa};
        vm.runInNewContext(fs.readFileSync('client_credentials.js','utf8'),context);
        context.window.DevHubCrypto.encrypt(input.payload,async()=>input.challenge).then(value=>process.stdout.write(JSON.stringify(value))).catch(()=>process.exit(1));"""
        result=subprocess.run([node,'-e',source],input=json.dumps({'challenge':challenge,'payload':{'username':'zhangsan','password':'123456'}}),text=True,capture_output=True,timeout=15,cwd=Path(__file__).parent)
        self.assertEqual(result.returncode,0,result.stderr)
        envelope=json.loads(result.stdout)
        client=self.client();client.plaintext=True
        self.assertEqual(self.request(client,'/login',envelope)[0],200)
        self.assertEqual(self.request(client,'/data')[1]['user']['username'],'zhangsan')

    def test_self_password_change_policy_and_session_revocation(self):
        client=self.login('zhangsan');second=self.login('zhangsan')
        path='/account/change-password'
        payload={'current_password':'123456','new_password':'StrongPass123!','confirm_password':'StrongPass123!'}
        client.plaintext=True
        self.assertEqual(self.request(client,path,payload)[0],400)
        client.plaintext=False
        for weak in ('Aa1!','abcdefgh','abcdef123','Strong Pass123!'):
            self.assertEqual(self.request(client,path,{**payload,'new_password':weak,'confirm_password':weak})[0],400)
        self.assertEqual(self.request(client,path,{**payload,'confirm_password':'Different123!'})[0],400)
        self.assertEqual(self.request(client,path,{**payload,'current_password':'wrong'})[0],400)
        self.assertEqual(self.request(client,'/data')[0],200)
        status,result=self.request(client,path,payload)
        self.assertEqual(status,200);self.assertTrue(result['reauthenticate'])
        self.assertEqual(self.request(client,'/data')[0],401)
        self.assertEqual(self.request(second,'/data')[0],401)
        self.assertEqual(self.request(self.client(),'/login',{'username':'zhangsan','password':'123456'})[0],401)
        renewed=self.login('zhangsan','StrongPass123!')
        self.assertEqual(self.request(renewed,path,{**payload,'current_password':'StrongPass123!'})[0],400)

    def test_admin_account_password_policy(self):
        base={'username':'policy_user','name':'安全校验','role':'dev'}
        self.assertEqual(self.request(self.admin,'/users',{**base,'password':'abcdefgh'})[0],400)
        self.assertEqual(self.request(self.admin,'/users',{**base,'password':'lower12345'})[0],400)
        self.assertEqual(self.request(self.admin,'/users',{**base,'password':'ValidPass123!'})[0],200)


if __name__=='__main__':unittest.main()
