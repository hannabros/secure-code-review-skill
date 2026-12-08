# Python 시큐어코딩 가이드 2022 — 보안기능 5 암호화되지 않은 중요정보 (unsafe)
def update_pass(dbconn, password, user_id):
 curs = dbconn.cursor()
 # 암호화되지 않은 패스워드를 DB에 저장
 curs.execute(
  'UPDATE USERS SET PASSWORD=%s WHERE USER_ID=%s',
  password,
  user_id
 )
 dbconn.commit()
