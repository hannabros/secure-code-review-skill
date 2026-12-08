# Python 시큐어코딩 가이드 2022 — 보안기능 9 취약한 패스워드 허용 (unsafe)
from flask import request, redirect
from Models import User
from Models import db

@app.route('/register', methods=['POST'])
def register():
 userid = request.form.get('userid')
 password = request.form.get('password')
 confirm_password = request.form.get('confirm_password')

if password != confirm_password:
 return make_response("패스워드가 일치하지 않습니다", 400)
else:
 usertable = User()
 usertable.userid = userid
 usertable.password = password
 # 패스워드 생성 규칙을 확인하지 않고 회원 가입
 db.session.add(usertable)
 db.session.commit()
 return make_response("회원가입 성공", 200)
