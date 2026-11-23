"""Read startup settings. Secrets stay in local TLS key files."""
import json
import re
from pathlib import Path
from urllib.parse import urlsplit


def load_config(path):
    path = Path(path).resolve()
    with path.open(encoding='utf-8') as stream:
        config = json.load(stream)
    if not isinstance(config, dict):
        raise ValueError('Configuration must be a JSON object')
    config.setdefault('host', '127.0.0.1')
    config.setdefault('port', 8443)
    config.setdefault('http_redirect_port', 8000)
    base_url=config.setdefault('base_url','')
    if not isinstance(base_url,str):raise ValueError('base_url must be an absolute URL or a path prefix')
    base_url=base_url.strip().rstrip('/')
    base_path=''
    base_origin=''
    if base_url:
        if base_url.startswith('/'):
            parsed=urlsplit(base_url)
            if parsed.netloc or parsed.query or parsed.fragment or parsed.path.startswith('//'):
                raise ValueError('base_url path prefix must be a path without query or fragment')
            base_path=parsed.path.rstrip('/')
        else:
            parsed=urlsplit(base_url)
            if parsed.scheme not in ('http','https') or not parsed.netloc or parsed.username or parsed.password or parsed.query or parsed.fragment:
                raise ValueError('base_url must use http:// or https:// and must not include credentials, query, or fragment')
            base_origin=f'{parsed.scheme}://{parsed.netloc}'
            base_path=parsed.path.rstrip('/')
        if base_path and (not re.fullmatch(r'(?:/[A-Za-z0-9._~-]+)*',base_path) or any(part in ('.','..') for part in base_path.split('/'))):
            raise ValueError('base_url path prefix may contain only simple URL path segments')
    config['base_url']=base_url
    config['base_path']=base_path
    config['base_origin']=base_origin
    bootstrap=config.setdefault('bootstrap_admin',{})
    if not isinstance(bootstrap,dict):raise ValueError('bootstrap_admin must be an object')
    username=bootstrap.setdefault('username','admin')
    name=bootstrap.setdefault('name','管理员')
    if not isinstance(username,str) or not re.fullmatch(r'[A-Za-z0-9_]{3,40}',username):
        raise ValueError('bootstrap_admin.username must contain 3–40 letters, numbers, or underscores')
    if not isinstance(name,str) or not name.strip() or len(name)>50:
        raise ValueError('bootstrap_admin.name must contain 1–50 characters')
    ttl = config.setdefault('auth', {}).setdefault('token_ttl_seconds', 7200)
    if type(ttl) is not int or ttl < 1:
        raise ValueError('auth.token_ttl_seconds must be a positive integer')
    for field in ('port', 'http_redirect_port'):
        if field == 'http_redirect_port' and config[field] is None:
            continue
        if type(config[field]) is not int or not 1 <= config[field] <= 65535:
            raise ValueError(field + ' must be a port number')
    if config['port'] == config['http_redirect_port']:
        raise ValueError('HTTPS and redirect ports must be different')
    tls = config.setdefault('tls', {})
    for field in ('certfile', 'keyfile'):
        value = tls.get(field)
        if not isinstance(value, str) or not value:
            raise ValueError('tls.' + field + ' is required')
        file = Path(value)
        tls[field] = str(file if file.is_absolute() else path.parent / file)
    login=config.setdefault('login_encryption',{})
    ttl=login.setdefault('challenge_ttl_seconds',120)
    if type(ttl) is not int or not 1<=ttl<=600:
        raise ValueError('login_encryption.challenge_ttl_seconds must be between 1 and 600')
    value=login.setdefault('private_key_file','certs/login-private-key.pem')
    if not isinstance(value,str) or not value:raise ValueError('login_encryption.private_key_file is required')
    file=Path(value)
    login['private_key_file']=str(file if file.is_absolute() else path.parent/file)
    return config
