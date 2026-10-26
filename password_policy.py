import re


def validate(password):
    if not isinstance(password,str) or not 8<=len(password)<=128:
        raise ValueError('密码长度需为8–128位')
    if any(character.isspace() for character in password):
        raise ValueError('密码不能包含空格或其他空白字符')
    groups=sum((bool(re.search(r'[A-Z]',password)),bool(re.search(r'[a-z]',password)),
        bool(re.search(r'[0-9]',password)),any(not character.isalnum() for character in password)))
    if groups<3:
        raise ValueError('密码需包含大写字母、小写字母、数字、符号中的至少3类')
