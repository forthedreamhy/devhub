import re


def validate(password):
    if not isinstance(password,str) or not 8<=len(password)<=64:
        raise ValueError('密码长度需为8–64位')
    if any(character.isspace() for character in password):
        raise ValueError('密码不能包含空格或其他空白字符')
    if not any(character.isalpha() for character in password) or not any(character.isdigit() for character in password) or not any(not character.isalnum() and not character.isspace() for character in password):
        raise ValueError('密码必须包含字母、数字和特殊字符')
