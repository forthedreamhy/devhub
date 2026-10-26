"""Explicit demo data for isolated integration tests only."""
import datetime
import server


def seed_demo_data():
    with server.connect() as d:
        d.execute('DELETE FROM users')
        users=[('admin','管理员','admin','admin123'),('zhangsan','张三','dev','123456'),('lisi','李四','dev','123456'),('wangwu','王五','dev','123456'),('zhaoliu','赵六','test','123456')]
        for username,name,role,password in users:
            d.execute('INSERT INTO users(username,name,role,password_hash) VALUES(?,?,?,?)',(username,name,role,server.password_hash(password)))
        tasks=[('用户中心改版','重构账号与权限管理模块，完成前后端联调。','进行中','2026-10-20','2026-11-08',62,[('zhangsan','前端'),('lisi','后端')]),('数据看板开发','搭建核心指标看板与可视化组件。','进行中','2026-10-22','2026-11-14',38,[('wangwu','前端'),('lisi','后端')]),('移动端适配','完成主要页面的响应式布局和兼容性验证。','待开始','2026-10-28','2026-11-18',0,[('zhangsan','前端'),('zhaoliu','测试')]),('接口文档整理','梳理接口定义、示例与错误码说明。','已完成','2026-10-12','2026-10-24',100,[('zhaoliu','测试'),('lisi','后端')])]
        for title,desc,status,start,end,pct,people in tasks:
            cur=d.execute('INSERT INTO tasks(title,description,status,start_date,end_date,progress,created_at) VALUES(?,?,?,?,?,?,?)',(title,desc,status,start,end,pct,datetime.datetime.now().isoformat(timespec='seconds')))
            for username,role in people:
                uid=d.execute('SELECT id FROM users WHERE username=?',(username,)).fetchone()[0]
                d.execute('INSERT INTO assignments VALUES(?,?,?)',(cur.lastrowid,uid,'验收人' if role=='测试' else '开发人'))
            if pct:
                uid=d.execute('SELECT id FROM users WHERE username=?',(people[0][0],)).fetchone()[0]
                d.execute('INSERT INTO updates(task_id,user_id,percent,note,update_date,created_at) VALUES(?,?,?,?,?,?)',(cur.lastrowid,uid,pct,'阶段进度已同步，按计划推进。',datetime.date.today().isoformat(),datetime.datetime.now().isoformat(timespec='seconds')))
    server.init_db()
