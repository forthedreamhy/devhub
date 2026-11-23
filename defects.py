import account_roles
"""Project defects, assigned development/testing staff, and role checks."""
import datetime
import base64
import binascii

STATUSES=('待处理','处理中','待验证','已关闭','已驳回')
SEVERITIES=('严重','一般','轻微')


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
    db.execute('''CREATE TABLE IF NOT EXISTS bug_images(id INTEGER PRIMARY KEY,bug_id INTEGER NOT NULL REFERENCES bugs(id) ON DELETE CASCADE,
        name TEXT NOT NULL,mime TEXT NOT NULL,data BLOB NOT NULL)''')
    db.execute("UPDATE bugs SET severity='严重' WHERE severity='阻塞'")
    db.execute("DELETE FROM bug_assignees WHERE role='tester' AND user_id!=(SELECT created_by FROM bugs WHERE id=bug_id)")
    db.execute("INSERT OR IGNORE INTO bug_assignees SELECT id,created_by,'tester' FROM bugs")


def members(db,bug_id):
    return [dict(row) for row in db.execute('''SELECT u.id,u.name,u.role AS account_role,
        CASE WHEN a.role='developer' THEN '研发人员' ELSE '测试人员' END AS role,a.role AS assignment_role
        FROM bug_assignees a JOIN users u ON u.id=a.user_id WHERE a.bug_id=? AND u.deleted_at IS NULL
        AND (a.role='tester' OR EXISTS(SELECT 1 FROM user_roles r WHERE r.user_id=u.id AND r.role='dev')) ORDER BY u.id''',(bug_id,))]


def permissions(bug,people,user):
    admin=account_roles.has(user,'admin')
    developer=any(p['id']==user['id'] and p['assignment_role']=='developer' for p in people)
    full=admin or bug['created_by']==user['id']
    verifier=full or account_roles.has(user,'product') or account_roles.has(user,'test')
    return {'can_edit':full,'can_process':full or (developer and bug['status'] not in ('已关闭','已驳回')) or (verifier and bug['status']=='待验证'),
        'can_close':verifier,'can_develop':developer,'can_delete':admin}


def serialize(db,row,user):
    bug=dict(row);bug['assignees']=members(db,row['id']);bug.update(permissions(bug,bug['assignees'],user))
    bug['image_count']=db.execute('SELECT COUNT(*) FROM bug_images WHERE bug_id=?',(row['id'],)).fetchone()[0]
    return bug


def data(db,user):
    bugs=[serialize(db,row,user) for row in db.execute('SELECT * FROM bugs ORDER BY id DESC').fetchall()]
    return {'bugs':bugs,'bug_projects':[dict(r) for r in db.execute('SELECT * FROM projects ORDER BY id DESC')],
        'bug_modules':[dict(r) for r in db.execute('SELECT * FROM modules ORDER BY id')],
        'bug_users':[account_roles.enrich(db,r) for r in db.execute("SELECT id,name,role FROM users WHERE deleted_at IS NULL AND EXISTS(SELECT 1 FROM user_roles r WHERE r.user_id=users.id AND r.role IN ('dev','test')) ORDER BY id")]}


def assigned(db,body,bug_id=None,creator_id=None):
    current=members(db,bug_id) if bug_id else [];result=[]
    for key,role,account_role in (('developers','developer','dev'),):
        values=body.get(key,[p['id'] for p in current if p['assignment_role']==role])
        if not isinstance(values,list) or not values:raise ValueError('请至少指定一名研发人员')
        for value in set(values):
            if isinstance(value,bool):raise ValueError('人员参数无效')
            uid=int(value)
            if not db.execute('SELECT 1 FROM users WHERE id=? AND deleted_at IS NULL AND EXISTS(SELECT 1 FROM user_roles r WHERE r.user_id=users.id AND r.role=?)',(uid,account_role)).fetchone():
                raise ValueError('请选择有效的研发账号')
            result.append((uid,role))
    creator_id=creator_id if creator_id is not None else db.execute('SELECT created_by FROM bugs WHERE id=?',(bug_id,)).fetchone()[0]
    result.append((creator_id,'tester'))
    return result


def fields(db,body,old=None):
    def get(key,default=''):return body.get(key,old[key] if old else default)
    title=str(get('title')).strip();description=str(get('description')).strip();severity=get('severity','一般')
    if not title or ((not old or 'title' in body) and len(title)>50):raise ValueError('缺陷标题必填且不能超过50字')
    if not description or ((not old or 'description' in body) and len(description)>300):raise ValueError('缺陷说明必填且不能超过300字')
    if severity not in SEVERITIES:raise ValueError('程度只能选择严重、一般或轻微')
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


def save_images(db,bug_id,images):
    if not isinstance(images,list) or len(images)>5:raise ValueError('每个缺陷最多添加5张图片')
    keep=[];uploads=[]
    for image in images:
        if not isinstance(image,dict):raise ValueError('图片参数无效')
        if 'id' in image:
            image_id=image['id']
            if type(image_id) is not int or image_id in keep or not db.execute('SELECT 1 FROM bug_images WHERE id=? AND bug_id=?',(image_id,bug_id)).fetchone():raise ValueError('图片不属于该缺陷')
            keep.append(image_id);continue
        data_url=image.get('data_url','')
        if not isinstance(data_url,str) or len(data_url)>7*1024*1024:raise ValueError('单张图片不能超过5MB')
        try:
            header,encoded=data_url.split(',',1)
            mime=header.removeprefix('data:').removesuffix(';base64')
            if header!='data:'+mime+';base64' or mime not in ('image/png','image/jpeg','image/gif','image/webp'):raise ValueError()
            data=base64.b64decode(encoded,validate=True)
            valid=(mime=='image/png' and data.startswith(b'\x89PNG\r\n\x1a\n')) or (mime=='image/jpeg' and data.startswith(b'\xff\xd8\xff')) or (mime=='image/gif' and data[:6] in (b'GIF87a',b'GIF89a')) or (mime=='image/webp' and data[:4]==b'RIFF' and data[8:12]==b'WEBP')
            if not valid:raise ValueError()
        except (ValueError,binascii.Error):raise ValueError('仅支持有效的PNG、JPEG、GIF或WebP图片')
        if len(data)>5*1024*1024:raise ValueError('单张图片不能超过5MB')
        uploads.append((bug_id,str(image.get('name','图片'))[:200],mime,data))
    for row in db.execute('SELECT id FROM bug_images WHERE bug_id=?',(bug_id,)).fetchall():
        if row['id'] not in keep:db.execute('DELETE FROM bug_images WHERE id=?',(row['id'],))
    db.executemany('INSERT INTO bug_images(bug_id,name,mime,data) VALUES(?,?,?,?)',uploads)


def save(db,body,user,bug_id=None):
    now=datetime.datetime.now().isoformat(timespec='seconds')
    if bug_id is None:
        project,module,title,description,severity,due=fields(db,body)
        people=assigned(db,body,creator_id=user['id'])
        bug_id=db.execute('''INSERT INTO bugs(project_id,module_id,title,description,severity,due_date,created_by,created_at,updated_at)
            VALUES(?,?,?,?,?,?,?,?,?)''',(project,module,title,description,severity,due,user['id'],now,now)).lastrowid
        db.executemany('INSERT INTO bug_assignees VALUES(?,?,?)',[(bug_id,uid,role) for uid,role in people])
        action='新建缺陷';note='等待研发处理'
    else:
        old=db.execute('SELECT * FROM bugs WHERE id=?',(bug_id,)).fetchone()
        if not old:raise LookupError('缺陷不存在')
        rights=permissions(old,members(db,bug_id),user)
        if not rights['can_process']:raise PermissionError('只有新建人、相关研发、需求或测试人员可以更新该缺陷')
        if not rights['can_edit'] and any(key in body for key in ('title','description','project_id','module_id','severity','developers','testers','due_date','images')):
            raise PermissionError('当前账号仅能更新处理状态与说明')
        status=body.get('status',old['status']);note=str(body.get('resolution',old['resolution'])).strip()
        if status not in STATUSES:raise ValueError('处理状态无效')
        if 'resolution' in body and len(note)>300:raise ValueError('修复或验证说明不能超过300字')
        allowed=(['处理中','待验证'] if rights['can_develop'] else [])+(['已关闭','已驳回'] if rights['can_close'] else [])
        if not rights['can_edit'] and status not in allowed:raise PermissionError('当前账号不能执行该处理操作')
        if status!=old['status'] and status in ('已关闭','已驳回'):
            if not rights['can_close']:raise PermissionError('仅管理员、新建人、需求或测试人员可以验收缺陷')
            if not account_roles.has(user,'admin') and old['status']!='待验证':raise ValueError('缺陷提交待验证后才能验收')
        if status!=old['status'] and status in ('待验证','已关闭','已驳回') and not note:raise ValueError('请填写修复或验证说明')
        project,module,title,description,severity,due=fields(db,body,old)
        db.execute('''UPDATE bugs SET project_id=?,module_id=?,title=?,description=?,severity=?,due_date=?,status=?,resolution=?,updated_at=? WHERE id=?''',
            (project,module,title,description,severity,due,status,note,now,bug_id))
        if 'developers' in body:
            people=assigned(db,body,bug_id);db.execute('DELETE FROM bug_assignees WHERE bug_id=?',(bug_id,))
            db.executemany('INSERT INTO bug_assignees VALUES(?,?,?)',[(bug_id,uid,role) for uid,role in people])
        action=old['status']+' → '+status if status!=old['status'] else '更新缺陷'
    if 'images' in body:save_images(db,bug_id,body['images'])
    db.execute('INSERT INTO bug_events(bug_id,user_id,action,note,created_at) VALUES(?,?,?,?,?)',(bug_id,user['id'],action,note,now))
    return {'ok':True,'id':bug_id}


def detail(db,bug_id,user):
    row=db.execute('SELECT * FROM bugs WHERE id=?',(bug_id,)).fetchone()
    if not row:return None
    bug=serialize(db,row,user)
    bug['images']=[{'id':r['id'],'name':r['name'],'data_url':'data:'+r['mime']+';base64,'+base64.b64encode(r['data']).decode('ascii')} for r in db.execute('SELECT * FROM bug_images WHERE bug_id=? ORDER BY id',(bug_id,))]
    bug['events']=[dict(r) for r in db.execute('''SELECT e.action,e.note,e.created_at,u.name FROM bug_events e
        JOIN users u ON u.id=e.user_id WHERE e.bug_id=? ORDER BY e.id DESC''',(bug_id,))]
    return bug
