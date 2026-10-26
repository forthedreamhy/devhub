"""Allow-listed task text, shared by create and edit API paths."""
import re

CHINESE = '\u3007\u3400-\u4dbf\u4e00-\u9fff\uf900-\ufaff'
NAME = re.compile('['+CHINESE+r'A-Za-z0-9_\-]+')
DESCRIPTION = re.compile('['+CHINESE+r'A-Za-z0-9'+re.escape('-_.,@*+#&，。、\\/[]【】')+']*')


def validate(title, description):
    if not isinstance(title, str) or not title:
        raise ValueError('请填写任务名称')
    if len(title) > 50:
        raise ValueError('任务名称不能超过50个字符')
    if not NAME.fullmatch(title):
        raise ValueError('任务名称只允许中文、英文字母、数字、-和_，不能包含空格或换行')
    if not isinstance(description, str):
        raise ValueError('任务说明必须为文本')
    if len(description) > 500:
        raise ValueError('任务说明不能超过500个字符')
    if not DESCRIPTION.fullmatch(description):
        raise ValueError('任务说明只允许中文、英文字母、数字及-_.,@*+#&，。、\\/[]【】，不能包含空格或换行')
    return title, description
