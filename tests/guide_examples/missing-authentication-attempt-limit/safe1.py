# Python 시큐어코딩 가이드 2022 — 보안기능 16 반복된 인증시도 제한 기능 부재 (safe)
import hashlib
from django.shortcuts import render
from .models import LoginFail

LOGIN_TRY_LIMIT = 5

def login(request):
 user_id = request.POST.get('user_id', '')
 user_pw = request.POST.get('user_pw', '')
 sha = hashlib.sha256()
 sha.update(user_pw.encode('utf-8'))
 hashed_passwd = get_user_pw(user_id)

 if sha.hexdigest() == hashed_passwd:
  # 로그인 성공 시 실패 횟수 삭제
  LoginFail.objects.filter(user_id=user_id).delete()
  return render(request, '/index.html', {'state':'login_success'})
