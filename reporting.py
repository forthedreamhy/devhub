import account_roles
"""Scheduled progress requests and durable in-app notifications."""
import datetime
import time


def init_schema(db):
    # One statement per execute keeps the caller's migration transaction intact.
    statements = [
        '''CREATE TABLE IF NOT EXISTS report_requests(
            id INTEGER PRIMARY KEY, title TEXT NOT NULL, scope TEXT NOT NULL CHECK(scope IN ('all','project')),
            project_id INTEGER REFERENCES projects(id) ON DELETE SET NULL, scope_name TEXT NOT NULL,
            starts_at INTEGER NOT NULL, due_at INTEGER NOT NULL, note TEXT NOT NULL DEFAULT '',
            created_by INTEGER NOT NULL REFERENCES users(id), created_at INTEGER NOT NULL)''',
        '''CREATE TABLE IF NOT EXISTS report_notifications(
            request_id INTEGER NOT NULL REFERENCES report_requests(id) ON DELETE CASCADE,
            user_id INTEGER NOT NULL REFERENCES users(id), read_at INTEGER,
            PRIMARY KEY(request_id,user_id))''',
        '''CREATE TABLE IF NOT EXISTS report_items(
            request_id INTEGER NOT NULL REFERENCES report_requests(id) ON DELETE CASCADE,
            task_id INTEGER NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
            user_id INTEGER NOT NULL REFERENCES users(id),
            submitted_update_id INTEGER REFERENCES updates(id) ON DELETE SET NULL, submitted_at INTEGER,
            PRIMARY KEY(request_id,task_id,user_id))''',
        'CREATE INDEX IF NOT EXISTS report_notification_user ON report_notifications(user_id,request_id)',
        'CREATE INDEX IF NOT EXISTS report_items_user ON report_items(user_id,request_id)',
    ]
    for statement in statements:
        db.execute(statement)


def parse_time(value):
    if not isinstance(value, str):
        raise ValueError('请填写有效的汇报时间')
    try:
        parsed = datetime.datetime.fromisoformat(value.replace('Z', '+00:00'))
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=datetime.timezone(datetime.timedelta(hours=8)))
        return int(parsed.timestamp())
    except (ValueError, OverflowError):
        raise ValueError('请填写有效的汇报时间') from None


def publish(db, body, actor_id):
    now = int(time.time())
    starts_at = parse_time(body.get('starts_at'))
    due_at = parse_time(body.get('due_at'))
    title = str(body.get('title', '任务进度汇报')).strip()
    if not title or len(title) > 100 or due_at <= starts_at or due_at <= now:
        raise ValueError('请填写标题，截止时间须晚于开始时间和当前时间')
    project_id = body.get('project_id')
    if project_id is not None:
        if isinstance(project_id, bool):
            raise ValueError('项目参数无效')
        project_id = int(project_id)
        project = db.execute('SELECT name FROM projects WHERE id=?', (project_id,)).fetchone()
        if not project:
            raise ValueError('项目不存在')
        scope, scope_name = 'project', project['name']
    else:
        scope, scope_name = 'all', '所有项目'
    request_id = db.execute('''INSERT INTO report_requests(title,scope,project_id,scope_name,starts_at,due_at,note,created_by,created_at)
        VALUES(?,?,?,?,?,?,?,?,?)''', (title,scope,project_id,scope_name,starts_at,due_at,str(body.get('note','')).strip(),actor_id,now)).lastrowid
    pairs = db.execute('''SELECT DISTINCT a.task_id,a.user_id FROM assignments a JOIN tasks t ON t.id=a.task_id
        JOIN users u ON u.id=a.user_id WHERE u.deleted_at IS NULL AND (? IS NULL OR t.project_id=?)''', (project_id,project_id)).fetchall()
    recipients = {row['id'] for row in db.execute('SELECT id FROM users WHERE deleted_at IS NULL')} if scope=='all' else {row['user_id'] for row in pairs}
    db.executemany('INSERT INTO report_notifications(request_id,user_id) VALUES(?,?)', [(request_id,uid) for uid in sorted(recipients)])
    db.executemany('INSERT INTO report_items(request_id,task_id,user_id) VALUES(?,?,?)', [(request_id,row['task_id'],row['user_id']) for row in pairs])
    return {'ok':True,'id':request_id,'recipient_count':len(recipients),'required_count':len(pairs)}


def active_items(db, request_id, user_id=None):
    return [dict(row) for row in db.execute('''SELECT i.*,t.title AS task_title,t.progress,u.name AS user_name,
        up.percent AS submitted_percent,up.note AS submitted_note FROM report_items i
        JOIN tasks t ON t.id=i.task_id JOIN users u ON u.id=i.user_id
        LEFT JOIN updates up ON up.id=i.submitted_update_id
        WHERE i.request_id=? AND (? IS NULL OR i.user_id=?) AND u.deleted_at IS NULL
        AND EXISTS(SELECT 1 FROM assignments a WHERE a.task_id=i.task_id AND a.user_id=i.user_id)
        ORDER BY u.id,t.id''', (request_id,user_id,user_id))]


def summary(request, items, now):
    result=dict(request)
    result['status']='未开始' if now<request['starts_at'] else '已截止' if now>request['due_at'] else '汇报中'
    result['required_count']=len(items)
    result['submitted_count']=sum(item['submitted_at'] is not None for item in items)
    result['pending_count']=len(items)-result['submitted_count']
    result['overdue_count']=result['pending_count'] if now>request['due_at'] else 0
    result['late_count']=sum(item['submitted_at'] is not None and item['submitted_at']>request['due_at'] for item in items)
    return result


def data(db, user):
    now=int(time.time())
    notifications=[]
    for row in db.execute('''SELECT r.*,n.read_at FROM report_notifications n JOIN report_requests r ON r.id=n.request_id
        WHERE n.user_id=? ORDER BY r.id DESC''', (user['id'],)).fetchall():
        items=active_items(db,row['id'],user['id'])
        entry=summary(row,items,now);entry['items']=items
        notifications.append(entry)
    requests=[]
    if account_roles.can_view(user,'project-management'):
        for row in db.execute('SELECT * FROM report_requests ORDER BY id DESC').fetchall():
            entry=summary(row,active_items(db,row['id']),now)
            entry['recipient_count']=db.execute('''SELECT COUNT(*) FROM report_notifications n JOIN users u ON u.id=n.user_id
                WHERE request_id=? AND u.deleted_at IS NULL''',(row['id'],)).fetchone()[0]
            requests.append(entry)
    return {'notifications':notifications,'report_requests':requests}


def detail(db, request_id):
    row=db.execute('SELECT * FROM report_requests WHERE id=?',(request_id,)).fetchone()
    if not row:
        return None
    items=active_items(db,request_id)
    result=summary(row,items,int(time.time()));result['items']=items
    result['recipients']=[dict(r) for r in db.execute('''SELECT u.id,u.name,n.read_at FROM report_notifications n JOIN users u ON u.id=n.user_id
        WHERE n.request_id=? AND u.deleted_at IS NULL ORDER BY u.id''',(request_id,))]
    return result


def task_reminders(db, task_id, user, maintained_at):
    now=int(time.time())
    maintained=int(datetime.datetime.fromisoformat(maintained_at).timestamp()) if maintained_at else None
    rows=db.execute('''SELECT DISTINCT r.id,r.title,r.created_at,r.starts_at,r.due_at,u.name,i.user_id
        FROM report_items i JOIN report_requests r ON r.id=i.request_id JOIN users u ON u.id=i.user_id
        WHERE i.task_id=? AND i.submitted_at IS NULL AND u.deleted_at IS NULL
        AND (?=1 OR i.user_id=?) AND EXISTS(SELECT 1 FROM assignments a WHERE a.task_id=i.task_id AND a.user_id=i.user_id)
        ORDER BY r.id DESC,u.id''',(task_id,int(account_roles.has(user,'admin')),user['id'])).fetchall()
    grouped={}
    for row in rows:
        entry=grouped.setdefault(row['id'],{'request_id':row['id'],'title':row['title'],'published_at':row['created_at'],
            'starts_at':row['starts_at'],'due_at':row['due_at'],'overdue':now>row['due_at'],
            'maintenance_stale':maintained is None or maintained<row['created_at'],'pending_names':[]})
        entry['pending_names'].append(row['name'])
    return list(grouped.values())
