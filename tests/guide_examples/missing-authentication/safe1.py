# Python 시큐어코딩 가이드 2022 — 보안기능 1 적절한 인증 없는 중요 기능 허용 (safe)
from django.contrib.auth.decorators import login_required
from django.shortcuts import render
from re import escape
import hashlib

# login_required decorator를 사용해 login된 사용자만 접근하도록 처리
@login_required
def change_password(request):
 new_pwd = request.POST.get('new_password','')
crnt_pwd = request.POST.get('current_password','')

# 로그인한 사용자 정보를 세션에서 가져온다.
user = '%s' % escape(request.session['userid'])

crnt_h = hashlib.sha256(crnt_pwd.encode())
h_pwd = crnt_h.hexdigest()

# DB에서 기존 사용자의 Hash된 패스워드 가져오기
old_pwd = get_password_from_db(user)

# 패스워드를 변경하기 전 사용자에 대한 재인증을 수행한다.
if old_pwd == h_pwd:
 new_h = hashlib.sha256(new_pwd.encode())
 update_password_from_db(user, new_h.hexdigest())
 return render(request, '/success.html')
else:
 return render(request, 'failed.html', {'error': '패스워드가 일치하지 않습니다'})
