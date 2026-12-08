# Python 시큐어코딩 가이드 2022 — 보안기능 5 암호화되지 않은 중요정보 (safe)
from Crypto.Hash import SHA256

def update_pass(dbconn, password, user_id, salt):
 # 단방향 암호화를 이용하여 패스워드를 암호화
 hash_obj = SHA256.new()
 hash_obj.update(bytes(password + salt, 'utf-8'))
 hash_pwd = hash_obj.hexdigest()
 curs = dbconn.cursor()
 curs.execute(
 'UPDATE USERS SET PASSWORD=%s WHERE USER_ID=%s',
 (hash_pwd, user_id)
)
dbconn.commit()
