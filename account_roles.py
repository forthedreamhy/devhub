"""Account role memberships and backwards-compatible primary role support."""
ORDER = ('admin','project_manager','dev_manager','dev','product','test')
COMMON_MENUS = ('todos','overview','projects','tasks','bugs','updates','notifications','project-management','availability','weekly-management')


def init_schema(db):
    schema=db.execute("SELECT sql FROM sqlite_master WHERE type='table' AND name='user_roles'").fetchone()
    if schema and 'project_manager' not in schema['sql']:
        # Older versions constrain this table to the original four roles.
        db.execute('DROP TRIGGER IF EXISTS user_roles_insert')
        db.execute('DROP TRIGGER IF EXISTS user_roles_primary_update')
        db.execute('ALTER TABLE user_roles RENAME TO user_roles_legacy')
    db.execute('''CREATE TABLE IF NOT EXISTS user_roles(
        user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        role TEXT NOT NULL CHECK(role IN ('admin','project_manager','dev_manager','dev','product','test')),
        PRIMARY KEY(user_id,role))''')
    if schema and 'project_manager' not in schema['sql']:
        db.execute('INSERT INTO user_roles SELECT * FROM user_roles_legacy')
        db.execute('DROP TABLE user_roles_legacy')
    db.execute('''INSERT INTO user_roles(user_id,role) SELECT id,role FROM users
        WHERE NOT EXISTS(SELECT 1 FROM user_roles r WHERE r.user_id=users.id)''')
    # Keep old integrations that write users.role working. The account API then
    # writes the complete requested membership within the same transaction.
    db.execute('''CREATE TRIGGER IF NOT EXISTS user_roles_insert AFTER INSERT ON users BEGIN
        INSERT INTO user_roles(user_id,role) VALUES(NEW.id,NEW.role); END''')
    db.execute('''CREATE TRIGGER IF NOT EXISTS user_roles_primary_update AFTER UPDATE OF role ON users
        WHEN OLD.role<>NEW.role BEGIN DELETE FROM user_roles WHERE user_id=NEW.id;
        INSERT INTO user_roles(user_id,role) VALUES(NEW.id,NEW.role); END''')


def roles(db, uid):
    selected={row['role'] for row in db.execute('SELECT role FROM user_roles WHERE user_id=?',(uid,))}
    return [role for role in ORDER if role in selected]


def enrich(db, user):
    result=dict(user);result['roles']=roles(db,user['id']);result['menus']=menu_permissions(result)
    return result


def menu_permissions(user):
    if not any(has(user,role) for role in ORDER):return []
    return list(COMMON_MENUS)+(['users'] if has(user,'admin') else [])


def can_view(user, menu):
    return menu in menu_permissions(user)


def has(user, role):
    if user is None:return False
    try:return role in user['roles']
    except (KeyError,IndexError):return user['role']==role


def parse(body, current=None):
    values=body.get('roles', [body['role']] if 'role' in body else current or [])
    if not isinstance(values,list) or not values or len(values)>len(ORDER) or any(not isinstance(v,str) or v not in ORDER for v in values):
        raise ValueError('请至少选择一个有效角色：管理员、项目经理、研发经理、研发、需求、测试')
    if 'roles' in body and 'role' in body and body['role'] not in values:
        raise ValueError('角色参数不一致')
    return [role for role in ORDER if role in values]


def save(db, uid, values):
    db.execute('DELETE FROM user_roles WHERE user_id=?',(uid,))
    db.executemany('INSERT INTO user_roles(user_id,role) VALUES(?,?)',[(uid,role) for role in values])
