import account_roles
"""Build a unified, permission-scoped to-do list from the source records."""
import datetime
import time


def date_deadline(value):
    try:
        return int(datetime.datetime.combine(datetime.date.fromisoformat(value),datetime.time(23,59,59),datetime.timezone(datetime.timedelta(hours=8))).timestamp())
    except (ValueError,TypeError):return None


def data(db,user):
    admin=int(account_roles.has(user,'admin'));uid=user['id'];now=int(time.time());result=[]
    for row in db.execute('''SELECT t.id,t.title,t.progress,t.status,t.end_date,p.name AS project_name,a.user_id,u.name AS user_name,
        GROUP_CONCAT(DISTINCT a.role) AS assignment_roles FROM assignments a JOIN tasks t ON t.id=a.task_id
        JOIN users u ON u.id=a.user_id LEFT JOIN projects p ON p.id=t.project_id
        WHERE u.deleted_at IS NULL AND (?=1 OR a.user_id=?) GROUP BY t.id,a.user_id ORDER BY t.id DESC''',(admin,uid)):
        item=dict(row);item.update({'key':f"task:{row['id']}:{row['user_id']}",'kind':'dev_task','task_id':row['id'],
            'due_at':date_deadline(row['end_date']),'done':row['status']=='已完成' or row['progress']==100})
        result.append(item)
    for row in db.execute('''SELECT r.id AS request_id,r.title,r.week_start,r.week_end,r.due_at,e.user_id,u.name AS user_name,e.submitted_at
        FROM weekly_entries e JOIN weekly_requests r ON r.id=e.request_id JOIN users u ON u.id=e.user_id
        WHERE u.deleted_at IS NULL AND (?=1 OR e.user_id=?)''',(admin,uid)):
        item=dict(row);item.update({'key':f"weekly:{row['request_id']}:{row['user_id']}",'kind':'weekly','done':row['submitted_at'] is not None})
        result.append(item)
    for row in db.execute('''SELECT r.id AS request_id,r.title,r.scope_name AS project_name,r.starts_at,r.due_at,i.task_id,t.title AS task_title,
        i.user_id,u.name AS user_name,i.submitted_at FROM report_items i JOIN report_requests r ON r.id=i.request_id
        JOIN users u ON u.id=i.user_id JOIN tasks t ON t.id=i.task_id WHERE u.deleted_at IS NULL AND (?=1 OR i.user_id=?)
        AND EXISTS(SELECT 1 FROM assignments a WHERE a.task_id=i.task_id AND a.user_id=i.user_id)''',(admin,uid)):
        item=dict(row);item.update({'key':f"report:{row['request_id']}:{row['task_id']}:{row['user_id']}",'kind':'progress_report','done':row['submitted_at'] is not None})
        result.append(item)
    for row in db.execute('''SELECT b.id AS bug_id,b.title,b.status AS bug_status,b.due_date,p.name AS project_name,
        a.user_id,GROUP_CONCAT(DISTINCT a.role) AS assignment_roles,u.name AS user_name FROM bugs b JOIN bug_assignees a ON a.bug_id=b.id
        JOIN users u ON u.id=a.user_id JOIN projects p ON p.id=b.project_id WHERE u.deleted_at IS NULL AND (?=1 OR a.user_id=?)
        AND ((a.role='developer' AND EXISTS(SELECT 1 FROM user_roles r WHERE r.user_id=u.id AND r.role='dev')) OR (a.role='tester' AND EXISTS(SELECT 1 FROM user_roles r WHERE r.user_id=u.id AND r.role='test')))
        GROUP BY b.id,a.user_id''',(admin,uid)):
        item=dict(row);roles=row['assignment_roles'].split(',');done=row['bug_status'] in ('已关闭','已驳回') or (roles==['developer'] and row['bug_status']=='待验证')
        item.update({'key':f"bug:{row['bug_id']}:{row['user_id']}",'kind':'bug','due_at':date_deadline(row['due_date']),
            'done':done,'waiting':roles==['tester'] and row['bug_status'] in ('待处理','处理中')})
        result.append(item)
    for item in result:
        item['overdue']=not item['done'] and item['due_at'] is not None and now>item['due_at']
        item['status']='已完成' if item['done'] else '等待修复' if item.get('waiting') else '未开始' if item.get('starts_at',0)>now else '已逾期' if item['overdue'] else '待处理'
    result.sort(key=lambda item:(item['done'],item['due_at'] if item['due_at'] is not None else float('inf'),item['key']))
    return result
