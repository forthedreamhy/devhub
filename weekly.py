import account_roles
"""Weekly report assignments, persisted in the same SQLite database."""
import datetime
import time
from reporting import parse_time


def init_schema(db):
    db.execute('''CREATE TABLE IF NOT EXISTS weekly_requests(
        id INTEGER PRIMARY KEY,title TEXT NOT NULL,week_start TEXT NOT NULL,week_end TEXT NOT NULL,
        due_at INTEGER NOT NULL,note TEXT NOT NULL DEFAULT '',created_by INTEGER NOT NULL REFERENCES users(id),created_at INTEGER NOT NULL)''')
    db.execute('''CREATE TABLE IF NOT EXISTS weekly_entries(
        request_id INTEGER NOT NULL REFERENCES weekly_requests(id) ON DELETE CASCADE,
        user_id INTEGER NOT NULL REFERENCES users(id),completed_work TEXT NOT NULL DEFAULT '',
        next_plan TEXT NOT NULL DEFAULT '',issues TEXT NOT NULL DEFAULT '',read_at INTEGER,
        submitted_at INTEGER,updated_at INTEGER,PRIMARY KEY(request_id,user_id))''')
    db.execute('CREATE INDEX IF NOT EXISTS weekly_entries_user ON weekly_entries(user_id,request_id)')
    if 'content' not in {row['name'] for row in db.execute('PRAGMA table_info(weekly_entries)')}:
        db.execute("ALTER TABLE weekly_entries ADD COLUMN content TEXT NOT NULL DEFAULT ''")
        db.execute("""UPDATE weekly_entries SET content=completed_work
            || CASE WHEN next_plan<>'' THEN char(10)||char(10)||'下周计划：'||char(10)||next_plan ELSE '' END
            || CASE WHEN issues<>'' THEN char(10)||char(10)||'问题与风险：'||char(10)||issues ELSE '' END""")


def publish(db,body,actor_id):
    now=int(time.time());title=str(body.get('title','研发周报')).strip()
    try:
        start=datetime.date.fromisoformat(body.get('week_start',''))
        end=datetime.date.fromisoformat(body.get('week_end',''))
    except (ValueError,TypeError):raise ValueError('请填写有效的周报起止日期') from None
    due_at=parse_time(body.get('due_at'))
    if not title or len(title)>100 or end<start or due_at<=now:
        raise ValueError('请填写标题、正确的周报周期和未来的截止时间')
    recipients=[row['id'] for row in db.execute("SELECT id FROM users WHERE deleted_at IS NULL AND EXISTS(SELECT 1 FROM user_roles r WHERE r.user_id=users.id AND r.role='dev')")]
    if not recipients:raise ValueError('当前没有可下发的研发角色账号')
    request_id=db.execute('''INSERT INTO weekly_requests(title,week_start,week_end,due_at,note,created_by,created_at)
        VALUES(?,?,?,?,?,?,?)''',(title,start.isoformat(),end.isoformat(),due_at,str(body.get('note','')).strip(),actor_id,now)).lastrowid
    db.executemany('INSERT INTO weekly_entries(request_id,user_id) VALUES(?,?)',[(request_id,uid) for uid in recipients])
    return {'ok':True,'id':request_id,'recipient_count':len(recipients)}


def items(db,request_id):
    return [dict(row) for row in db.execute('''SELECT e.*,u.name,u.username FROM weekly_entries e JOIN users u ON u.id=e.user_id
        WHERE e.request_id=? AND u.deleted_at IS NULL ORDER BY u.id''',(request_id,))]


def data(db,user):
    notifications=[dict(row) for row in db.execute('''SELECT r.*,e.read_at,e.submitted_at,e.updated_at,e.content,e.completed_work
        FROM weekly_entries e JOIN weekly_requests r ON r.id=e.request_id WHERE e.user_id=? ORDER BY r.id DESC''',(user['id'],))]
    requests=[];now=int(time.time())
    if account_roles.can_view(user,'weekly-management'):
        for row in db.execute('SELECT * FROM weekly_requests ORDER BY id DESC').fetchall():
            entries=items(db,row['id']);request=dict(row)
            request['required_count']=len(entries)
            request['submitted_count']=sum(entry['submitted_at'] is not None for entry in entries)
            request['pending_count']=len(entries)-request['submitted_count']
            request['overdue_count']=request['pending_count'] if now>row['due_at'] else 0
            requests.append(request)
    return {'weekly_notifications':notifications,'weekly_requests':requests}


def detail(db,request_id):
    row=db.execute('SELECT * FROM weekly_requests WHERE id=?',(request_id,)).fetchone()
    if not row:return None
    result=dict(row);result['entries']=items(db,request_id)
    return result


def submit(db,request_id,user_id,body):
    entry=db.execute('SELECT 1 FROM weekly_entries WHERE request_id=? AND user_id=?',(request_id,user_id)).fetchone()
    if not entry:return None
    content=str(body.get('content',body.get('completed_work',''))).strip()
    if not content or len(content)>20000:
        raise ValueError('请填写周报内容，不超过20000字')
    now=int(time.time())
    db.execute('''UPDATE weekly_entries SET completed_work=?,content=?,read_at=COALESCE(read_at,?),
        submitted_at=COALESCE(submitted_at,?),updated_at=? WHERE request_id=? AND user_id=?''',(content,content,now,now,now,request_id,user_id))
    return {'ok':True}
