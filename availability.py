"""Developer availability based on overlapping planned development work."""
import datetime


def data(db,start,end,include_bugs=True,only_idle=True):
    first=datetime.date.fromisoformat(start);last=datetime.date.fromisoformat(end)
    if last<first:raise ValueError('结束日期不能早于开始日期')
    today=datetime.date.today().isoformat()
    result=[]
    for user in db.execute("SELECT id,name,username FROM users WHERE deleted_at IS NULL AND EXISTS(SELECT 1 FROM user_roles r WHERE r.user_id=users.id AND r.role='dev') ORDER BY id").fetchall():
        tasks=[dict(row) for row in db.execute('''SELECT DISTINCT t.id,t.title,t.start_date,t.end_date,t.progress,p.name AS project_name
            FROM tasks t JOIN assignments a ON a.task_id=t.id JOIN projects p ON p.id=t.project_id
            WHERE a.user_id=? AND a.role='开发人' AND t.status<>'已完成' AND t.progress<100
            AND t.start_date<=? AND (t.end_date>=? OR (t.end_date<? AND ?>=?)) ORDER BY t.start_date,t.id''',(user['id'],end,start,today,end,today))]
        bugs=[]
        if include_bugs:
            bugs=[dict(row) for row in db.execute('''SELECT DISTINCT b.id,b.title,b.status,b.created_at,b.due_date,p.name AS project_name
                FROM bugs b JOIN bug_assignees a ON a.bug_id=b.id JOIN projects p ON p.id=b.project_id
                WHERE a.user_id=? AND a.role='developer' AND b.status IN ('待处理','处理中')
                AND substr(b.created_at,1,10)<=? AND (b.due_date IS NULL OR b.due_date>=? OR (b.due_date<? AND ?>=?)) ORDER BY b.id''',(user['id'],end,start,today,end,today))]
        row=dict(user);row.update({'tasks':tasks,'bugs':bugs,'task_count':len(tasks),'bug_count':len(bugs),
            'unplanned_bug_count':sum(not bug['due_date'] for bug in bugs),'idle':not tasks and not bugs})
        result.append(row)
    idle=sum(row['idle'] for row in result)
    return {'developers':[row for row in result if row['idle'] or not only_idle],
        'total_count':len(result),'idle_count':idle,'busy_count':len(result)-idle,'start':start,'end':end,'include_bugs':include_bugs}
