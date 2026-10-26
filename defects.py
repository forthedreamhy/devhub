import account_roles
"""Project defects, assigned development/testing staff, and role checks."""
import datetime

STATUSES=('待处理','处理中','待验证','已关闭','已驳回')
SEVERITIES=('阻塞','严重','一般','轻微')


def init_schema(db):
    db.execute('''CREATE TABLE IF NOT EXISTS bugs(
        id INTEGER PRIMARY KEY,project_id INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
        module_id INTEGER REFERENCES modules(id) ON DELETE SET NULL,title TEXT NOT NULL,description TEXT NOT NULL,
        severity TEXT NOT NULL,status TEXT NOT NULL DEFAULT '待处理',resolution TEXT NOT NULL DEFAULT '',due_date TEXT,
        created_by INTEGER NOT NULL REFERENCES users(id),created_at TEXT NOT NULL,updated_at TEXT NOT NULL)''')
    db.execute('''CREATE TABLE IF NOT EXISTS bug_assignees(
        bug_id INTEGER NOT NULL REFERENCES bugs(id) ON DELETE CASCADE,user_id INTEGER NOT NULL REFERENCES users(id),
        role TEXT NOT NULL CHECK(role IN ('developer','tester')),PRIMARY KEY(bug_id,user_id,role))''')
    db.execute('''CREATE TABLE IF NOT EXISTS bug_events(
        id INTEGER PRIMARY KEY,bug_id INTEGER NOT NULL REFERENCES bugs(id) ON DELETE CASCADE,
        user_id INTEGER NOT NULL REFERENCES users(id),action TEXT NOT NULL,note TEXT NOT NULL,created_at TEXT NOT NULL)''')
    db.execute('CREATE INDEX IF NOT EXISTS bugs_project ON bugs(project_id)')
    db.execute('CREATE INDEX IF NOT EXISTS bug_assignee_user ON bug_assignees(user_id,bug_id)')


def members(db,bug_id):
    return [dict(row) for row in db.execute('''SELECT u.id,u.name,u.role AS account_role,
        CASE WHEN a.role='developer' THEN '研发人员' ELSE '测试人员' END AS role,a.role AS assignment_role
        FROM bug_assignees a JOIN users u ON u.id=a.user_id WHERE a.bug_id=? AND u.deleted_at IS NULL
        AND ((a.role='developer' AND EXISTS(SELECT 1 FROM user_roles r WHERE r.user_id=u.id AND r.role='dev')) OR (a.role='tester' AND EXISTS(SELECT 1 FROM user_roles r WHERE r.user_id=u.id AND r.role='test'))) ORDER BY u.id''',(bug_id,))]


def permissions(bug,people,user):
    admin=account_roles.has(user,'admin')
    tester=any(p['id']==user['id'] and p['assignment_role']=='tester' for p in people)
    developer=any(p['id']==user['id'] and p['assignment_role']=='developer' for p in people)
    full=admin or bug['created_by']==user['id'] or tester
    return {'can_edit':full,'can_process':full or (developer and bug['status'] not in ('已关闭','已驳回')),
        'can_close':admin or tester,'can_delete':admin}


def serialize(db,row,user):
    bug=dict(row);bug['assignees']=members(db,row['id']);bug.update(permissions(bug,bug['assignees'],user))
    return bug


def data(db,user):
    bugs=[serialize(db,row,user) for row in db.execute('SELECT * FROM bugs ORDER BY id DESC').fetchall()]
    return {'bugs':bugs,'bug_projects':[dict(r) for r in db.execute('SELECT * FROM projects ORDER BY id DESC')],
        'bug_modules':[dict(r) for r in db.execute('SELECT * FROM modules ORDER BY id')],
        'bug_users':[account_roles.enrich(db,r) for r in db.execute("SELECT id,name,role FROM users WHERE deleted_at IS NULL AND EXISTS(SELECT 1 FROM user_roles r WHERE r.user_id=users.id AND r.role IN ('dev','test')) ORDER BY id")]}


def assigned(db,body,bug_id=None):
    current=members(db,bug_id) if bug_id else [];result=[]
    for key,role,account_role in (('developers','developer','dev'),('testers','tester','test')):
        values=body.get(key,[p['id'] for p in current if p['assignment_role']==role])
        if not isinstance(values,list) or not values:raise ValueError('请至少指定一名研发人员和一名测试人员')
        for value in set(values):
            if isinstance(value,bool):raise ValueError('人员参数无效')
            uid=int(value)
            if not db.execute('SELECT 1 FROM users WHERE id=? AND deleted_at IS NULL AND EXISTS(SELECT 1 FROM user_roles r WHERE r.user_id=users.id AND r.role=?)',(uid,account_role)).fetchone():
                raise ValueError('请选择有效的研发账号和测试账号')
            result.append((uid,role))
    return result


def fields(db,body,old=None):
    def get(key,default=''):return body.get(key,old[key] if old else default)
    title=str(get('title')).strip();description=str(get('description')).strip();severity=get('severity','一般')
    if not title or len(title)>200 or not description or len(description)>20000 or severity not in SEVERITIES:
        raise ValueError('请填写缺陷标题、复现说明，并选择有效严重程度')
    project_id=int(get('project_id'))
    project=db.execute('SELECT name FROM projects WHERE id=?',(project_id,)).fetchone()
    if not project or (not old and project['name']=='默认项目'):raise ValueError('请选择实际项目')
    module=get('module_id',None)
    if old and project_id!=old['project_id'] and 'module_id' not in body:module=None
    module=int(module) if module else None
    if module and not db.execute('SELECT 1 FROM modules WHERE id=? AND project_id=?',(module,project_id)).fetchone():raise ValueError('模块不属于所选项目')
    due=get('due_date',None) or None
    if due:datetime.date.fromisoformat(due)
    return project_id,module,title,description,severity,due


def save(db,body,user,bug_id=None):
    now=datetime.datetime.now().isoformat(timespec='seconds')
    if bug_id is None:
        project,module,title,description,severity,due=fields(db,body)
        people=assigned(db,body)
        bug_id=db.execute('''INSERT INTO bugs(project_id,module_id,title,description,severity,due_date,created_by,created_at,updated_at)
            VALUES(?,?,?,?,?,?,?,?,?)''',(project,module,title,description,severity,due,user['id'],now,now)).lastrowid
        db.executemany('INSERT INTO bug_assignees VALUES(?,?,?)',[(bug_id,uid,role) for uid,role in people])
        action='新建缺陷';note='等待研发处理'
    else:
        old=db.execute('SELECT * FROM bugs WHERE id=?',(bug_id,)).fetchone()
        if not old:raise LookupError('缺陷不存在')
        rights=permissions(old,members(db,bug_id),user)
        if not rights['can_process']:raise PermissionError('只有登记人、相关研发或测试人员可以更新该缺陷')
        if not rights['can_edit'] and any(key in body for key in ('title','description','project_id','module_id','severity','developers','testers','due_date')):
            raise PermissionError('研发人员仅能更新处理状态与说明')
        status=body.get('status',old['status']);note=str(body.get('resolution',old['resolution'])).strip()
        if status not in STATUSES or len(note)>20000:raise ValueError('状态或处理说明无效')
        if not rights['can_edit'] and status not in ('处理中','待验证'):raise PermissionError('研发处理后请交由测试人员验证')
        if status!=old['status'] and status in ('已关闭','已驳回') and not rights['can_close']:raise PermissionError('仅管理员或指定测试人员可以关闭、驳回缺陷')
        if status!=old['status'] and status in ('待验证','已关闭','已驳回') and not note:raise ValueError('请填写修复或验证说明')
        project,module,title,description,severity,due=fields(db,body,old)
        db.execute('''UPDATE bugs SET project_id=?,module_id=?,title=?,description=?,severity=?,due_date=?,status=?,resolution=?,updated_at=? WHERE id=?''',
            (project,module,title,description,severity,due,status,note,now,bug_id))
        if 'developers' in body or 'testers' in body:
            people=assigned(db,body,bug_id);db.execute('DELETE FROM bug_assignees WHERE bug_id=?',(bug_id,))
            db.executemany('INSERT INTO bug_assignees VALUES(?,?,?)',[(bug_id,uid,role) for uid,role in people])
        action=old['status']+' → '+status if status!=old['status'] else '更新缺陷'
    db.execute('INSERT INTO bug_events(bug_id,user_id,action,note,created_at) VALUES(?,?,?,?,?)',(bug_id,user['id'],action,note,now))
    return {'ok':True,'id':bug_id}


def detail(db,bug_id,user):
    row=db.execute('SELECT * FROM bugs WHERE id=?',(bug_id,)).fetchone()
    if not row:return None
    bug=serialize(db,row,user)
    bug['events']=[dict(r) for r in db.execute('''SELECT e.action,e.note,e.created_at,u.name FROM bug_events e
        JOIN users u ON u.id=e.user_id WHERE e.bug_id=? ORDER BY e.id DESC''',(bug_id,))]
    return bug
