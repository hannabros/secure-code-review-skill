# Python 시큐어코딩 가이드 2022 — 보안기능 6 하드코드된 중요정보 (unsafe)
import pymysql

def query_execute(query):
 # user, passwd가 소스코드에 평문으로 하드코딩되어 있음
 dbconn = pymysql.connect(
  host='127.0.0.1',
  port='1234',
  user='root',
  passwd='1234',
 db='mydb',
 charset='utf8',
)
 curs = dbconn.cursor()
 curs.execute(query)
 dbconn.commit()
 dbconn.close()
