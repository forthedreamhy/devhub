"""Hybrid credential envelopes: RSA-OAEP-SHA256 + AES-256-GCM.

HTTPS authenticates the public-key endpoint; this layer also removes readable
credential fields from application request bodies. Challenges are one-use.
"""
import base64
import json
import os
import secrets
import time
from functools import lru_cache
from pathlib import Path
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.exceptions import InvalidTag


def init_schema(db):
    db.execute('CREATE TABLE IF NOT EXISTS credential_challenges(id TEXT PRIMARY KEY,expires_at INTEGER NOT NULL)')
    db.execute('CREATE INDEX IF NOT EXISTS credential_challenge_expiry ON credential_challenges(expires_at)')


def generate_key(path):
    path=Path(path);path.parent.mkdir(parents=True,exist_ok=True)
    key=rsa.generate_private_key(public_exponent=65537,key_size=3072)
    with os.fdopen(os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600),'wb') as stream:
        stream.write(key.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,serialization.NoEncryption()))


@lru_cache(maxsize=8)
def private_key(path):
    key=serialization.load_pem_private_key(Path(path).read_bytes(),password=None)
    if not isinstance(key,rsa.RSAPrivateKey) or key.key_size<2048:
        raise ValueError('Login encryption requires an RSA private key of at least 2048 bits')
    return key


def challenge(db,config):
    key=private_key(config['private_key_file'])
    challenge_id=secrets.token_urlsafe(32);now=int(time.time());ttl=config['challenge_ttl_seconds']
    db.execute('DELETE FROM credential_challenges WHERE expires_at<=?',(now,))
    db.execute('INSERT INTO credential_challenges VALUES(?,?)',(challenge_id,now+ttl))
    public=key.public_key().public_bytes(serialization.Encoding.DER,serialization.PublicFormat.SubjectPublicKeyInfo)
    return {'challenge_id':challenge_id,'public_key':base64.b64encode(public).decode(),'expires_in':ttl,'algorithm':'RSA-OAEP-256+A256GCM'}


def decrypt(db,config,envelope):
    if not isinstance(envelope,dict) or any(key in envelope for key in ('username','password')):
        raise ValueError('接口只接受加密凭据，请刷新页面后重试')
    challenge_id=envelope.get('challenge_id')
    if not isinstance(challenge_id,str) or len(challenge_id)>128:
        raise ValueError('登录加密凭据无效')
    db.execute('BEGIN IMMEDIATE')
    row=db.execute('SELECT expires_at FROM credential_challenges WHERE id=?',(challenge_id,)).fetchone()
    db.execute('DELETE FROM credential_challenges WHERE id=?',(challenge_id,))
    # Consume the challenge even if decryption or password checking fails.
    db.commit()
    if not row or row['expires_at']<=int(time.time()):
        raise ValueError('登录加密凭据已过期或已使用，请重试')
    try:
        def decoded(name,max_length):
            value=envelope.get(name)
            if not isinstance(value,str) or len(value)>max_length:raise ValueError()
            return base64.b64decode(value,validate=True)
        wrapped=decoded('encrypted_key',1024);iv=decoded('iv',64);ciphertext=decoded('ciphertext',16384)
        if len(iv)!=12:raise ValueError()
        key=private_key(config['private_key_file']).decrypt(wrapped,padding.OAEP(mgf=padding.MGF1(hashes.SHA256()),algorithm=hashes.SHA256(),label=None))
        if len(key)!=32:raise ValueError()
        payload=json.loads(AESGCM(key).decrypt(iv,ciphertext,challenge_id.encode()))
        if not isinstance(payload,dict):raise ValueError()
        return payload
    except (ValueError,TypeError,InvalidTag,UnicodeDecodeError):
        raise ValueError('登录密文校验失败，请重试') from None


def encrypt_for_test(challenge_data,payload):
    """Protocol interoperability helper for API clients/tests, not used by browsers."""
    key=AESGCM.generate_key(bit_length=256);iv=os.urandom(12)
    public=serialization.load_der_public_key(base64.b64decode(challenge_data['public_key']))
    encode=lambda value:base64.b64encode(value).decode()
    return {'challenge_id':challenge_data['challenge_id'],
        'encrypted_key':encode(public.encrypt(key,padding.OAEP(mgf=padding.MGF1(hashes.SHA256()),algorithm=hashes.SHA256(),label=None))),
        'iv':encode(iv),'ciphertext':encode(AESGCM(key).encrypt(iv,json.dumps(payload,ensure_ascii=False).encode(),challenge_data['challenge_id'].encode()))}
