"""Export authorization, completion gates, and XLSX content/format regression tests."""
import io
import json
import unittest
import urllib.error
import urllib.request
import zipfile
from xml.etree import ElementTree as ET

import server
import test_reporting as helpers
import test_weekly
import weekly_export

NS = {'s':weekly_export.NS}


class WeeklyExportTests(unittest.TestCase):
    setUpClass=classmethod(helpers.ReportingTests.setUpClass.__func__)
    tearDownClass=classmethod(helpers.ReportingTests.tearDownClass.__func__)
    setUp=helpers.ReportingTests.setUp
    tearDown=helpers.ReportingTests.tearDown
    client=helpers.ReportingTests.client
    request=helpers.ReportingTests.request
    login=helpers.ReportingTests.login
    create_weekly=test_weekly.WeeklyTests.create_weekly

    def export(self, ids, client=None):
        client=client or self.admin
        headers={'Content-Type':'application/json'}
        if getattr(client,'auth_token',None):headers['Authorization']='Bearer '+client.auth_token
        req=urllib.request.Request(self.base+'/api/weekly-requests/export',data=json.dumps({'request_ids':ids}).encode(),headers=headers)
        try:response=client.open(req,timeout=10)
        except urllib.error.HTTPError as exc:response=exc
        with response:return response.status,response.headers,response.read()

    def complete(self, request_id, text='本周完成接口联调。\n2. 修复权限问题。'):
        with server.connect() as db:
            db.execute('UPDATE weekly_entries SET content=?,submitted_at=1,updated_at=2 WHERE request_id=?',(text,request_id))

    def test_completion_auth_and_invalid_selections(self):
        first=self.create_weekly()['id'];second=self.create_weekly()['id']
        self.complete(first)
        self.assertEqual(self.export([first],self.client())[0],401)
        self.assertEqual(self.export([first],self.login('zhangsan'))[0],403)
        self.assertEqual(self.export([first,second])[0],400)
        self.assertIn('尚未全部填写',self.export([second])[2].decode())
        for invalid in ([],None,'1',[True],[0],['1'],[1]*101):self.assertEqual(self.export(invalid)[0],400)
        self.assertEqual(self.export([999999])[0],404)
        self.complete(second)
        self.assertEqual(self.export([first,second])[0],200)
        with server.connect() as db:db.execute('UPDATE weekly_entries SET content=? WHERE request_id=? AND user_id=2',(' ',first))
        self.assertEqual(self.export([first])[0],400)

    def test_matrix_order_people_union_and_layout(self):
        first=self.create_weekly()['id'];second=self.create_weekly()['id']
        self.complete(first);self.complete(second,'下一周完成验收')
        with server.connect() as db:
            db.execute("UPDATE weekly_requests SET week_start='2026-10-26',week_end='2026-11-01',title='第二周' WHERE id=?",(second,))
            db.execute('DELETE FROM weekly_entries WHERE request_id=? AND user_id=4',(first,))
            db.execute('DELETE FROM weekly_entries WHERE request_id=? AND user_id=2',(second,))
            db.execute("UPDATE users SET name='同名' WHERE id IN (2,3)")
        status,headers,body=self.export([second,first,first]);self.assertEqual(status,200)
        self.assertIn('spreadsheetml.sheet',headers['Content-Type'])
        self.assertIn("filename*=UTF-8''",headers['Content-Disposition'])
        self.assertEqual(headers['Cache-Control'],'no-store')
        with zipfile.ZipFile(io.BytesIO(body)) as archive:
            for filename in archive.namelist():ET.fromstring(archive.read(filename))
            sheet=ET.fromstring(archive.read('xl/worksheets/sheet1.xml'))
            rows=[[c.find('s:is/s:t',NS).text or '' for c in row] for row in sheet.findall('s:sheetData/s:row',NS)]
            self.assertEqual(rows[0],['日期','同名（zhangsan）','同名（lisi）','王五'])
            self.assertEqual(len(rows),3)
            self.assertEqual(rows[1][0],'2026-10-19\n至 2026-10-25')
            self.assertEqual(rows[2][0],'2026-10-26\n至 2026-11-01')
            self.assertEqual(rows[1][3],'未下发');self.assertEqual(rows[2][1],'未下发')
            self.assertIn('\n2.',rows[1][1])
            self.assertEqual(sheet.find('s:sheetViews/s:sheetView/s:pane',NS).get('topLeftCell'),'B2')
            self.assertIsNone(sheet.find('.//s:f',NS))
            self.assertIn('_xlnm.Print_Titles',archive.read('xl/workbook.xml').decode())

    def test_long_content_lossless_and_literal_text(self):
        report=self.create_weekly()['id']
        text='=HYPERLINK("bad")\n'+('中文 < & > 😀 _x0041_\n'*900)
        self.complete(report,text)
        _,_,body=self.export([report])
        with zipfile.ZipFile(io.BytesIO(body)) as archive:
            sheet=ET.fromstring(archive.read('xl/worksheets/sheet1.xml'))
            rows=sheet.findall('s:sheetData/s:row',NS)[1:]
            self.assertGreater(len(rows),1)
            self.assertTrue(all(row[0].find('s:is/s:t',NS).text=='2026-10-19\n至 2026-10-25' for row in rows))
            combined=''.join(row[1].find('s:is/s:t',NS).text or '' for row in rows)
            self.assertEqual(combined.replace('_x005F_x0041_','_x0041_'),text)
            self.assertTrue(all(float(row.get('ht'))<=409.5 for row in rows))
            self.assertIsNone(sheet.find('.//s:f',NS))
            self.assertTrue(all(c.get('t')=='inlineStr' for row in rows for c in row))
        for value in ('一'*20000,'a'*20000,'\n'*100,'😀'*20000):
            pieces=weekly_export.chunks(value)
            self.assertEqual(''.join(t for t,_ in pieces),value)
            self.assertTrue(all(n<=18 for _,n in pieces))

    def test_deleted_recipient_matches_dashboard_completion(self):
        report=self.create_weekly()['id']
        with server.connect() as db:
            db.execute("UPDATE users SET deleted_at='2026-10-26' WHERE id=4")
            db.execute('UPDATE weekly_entries SET content=?,submitted_at=1 WHERE request_id=? AND user_id IN (2,3)',('已完成',report))
        self.assertEqual(self.export([report])[0],200)
        with server.connect() as db:db.execute("UPDATE users SET deleted_at='2026-10-26' WHERE id IN (2,3)")
        self.assertEqual(self.export([report])[0],400)


if __name__=='__main__':unittest.main()
