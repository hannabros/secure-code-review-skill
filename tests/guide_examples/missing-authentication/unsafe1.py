# Python 시큐어코딩 가이드 2022 — 보안기능 1 적절한 인증 없는 중요 기능 허용 (unsafe, 들여쓰기 복구)
from django.shortcuts import render
from re import escape
import hashlib

def change_password(request):
    new_pwd = request.POST.get('new_password', '')

    # 로그인한 사용자 정보
    user = '%s' % escape(request.session['userid'])

    # 현재 password와 일치 여부를 확인하지 않고 수정함
    sha = hashlib.sha256(new_pwd.encode())
    update_password_from_db(user, sha.hexdigest())

    return render(request, '/success.html')
