# Python 시큐어코딩 가이드 2022 — 보안기능 9 취약한 패스워드 허용 (safe)
from flask import request, redirect
from Models import User
from Models import db
import re

@app.route('/register', methods=['POST'])
def register():
 userid = request.form.get('userid')
 password = request.form.get('password')
 confirm_password = request.form.get('confirm_password')

 if password != confirm_password:
  return make_response("패스워드가 일치하지 않습니다.", 400)

 if not check_password(password):
  return make_response("패스워드 조합규칙에 맞지 않습니다.", 400)
 else:
  usertable = User()
  usertable.userid = userid
  usertable.password = password

  db.session.add(usertable)
  db.session.commit()
  return make_response("회원가입 성공", 200)

def check_password(password):
 # 3종 이상 문자로 구성된 8자리 이상 패스워드 검사 정규식 적용
 PT1 = re.compile(r'^(?=.*[A-Z])(?=.*[a-z])[A-Za-z\d!@#$%^&*]{8,}$')
 PT2 = re.compile(r'^(?=.*[A-Z])(?=.*\d)[A-Za-z\d!@#$%^&*]{8,}$')
 PT3 = re.compile(r'^(?=.*[A-Z])(?=.*[!@#$%^&*])[A-Za-z\d!@#$%^&*]{8,}$')
 PT4 = re.compile(r'^(?=.*[a-z])(?=.*\d)[A-Za-z\d!@#$%^&*]{8,}$')
 PT5 = re.compile(r'^(?=.*[a-z])(?=.*[!@#$%^&*])[A-Za-z\d!@#$%^&*]{8,}$')
 PT6 = re.compile(r'^(?=.*\d)(?=.*[!@#$%^&*])[A-Za-z\d!@#$%^&*]{8,}$')

 # 문자 구성 상관없이 10자리 이상 패스워드 검사 정규식
 PT7 = re.compile(r'^[A-Za-z\d!@#$%^&*]{10,}$')

 for pattern in [PT1, PT2, PT3, PT4, PT5, PT6, PT7]:
  if pattern.match(password):
   return True
 return False
