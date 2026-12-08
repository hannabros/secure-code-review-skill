# Python 시큐어코딩 가이드 2022 — 보안기능 14 솔트 없이 일방향 해시 함수 사용 (safe)
import hashlib
import secrets

def get_hash_from_pwd(pw):
 # 솔트 값을 사용하면 길이가 짧은 패스워드로도 고강도의 해시를 생성할 수 있다.
 # 솔트 값은 사용자별로 유일하게 생성해야 하며, 패스워드와 함께 DB에 저장해야 한다
 salt = secrets.token_hex(32)
 h = hashlib.sha256(salt.encode() + pw.encode())

 return h.digest(), salt
