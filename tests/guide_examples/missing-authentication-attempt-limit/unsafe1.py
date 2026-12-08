# Python 시큐어코딩 가이드 2022 — 보안기능 16 반복된 인증시도 제한 기능 부재 (unsafe)
import hashlib
from django.shortcuts import render

def login(request):
 user_id = request.POST.get('user_id', '')
 user_pw = request.POST.get('user_pw', '')

 sha = hashlib.sha256()
 sha.update(user_pw.encode('utf-8'))

 hashed_passwd = get_user_pw(user_id)

 # 인증 시도에 따른 제한이 없어 반복적인 인증 시도가 가능
 if sha.hexdigest() == hashed_passwd:
  return render(request, '/index.html', {'state':'login_success'})
 else:
  return render(request, '/login.html', {'state':'login_failed'})
