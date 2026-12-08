# Python 시큐어코딩 가이드 2022 — 보안기능 12 사용자 하드디스크에 저장되는 쿠키를 통한 정보 노출 (safe)
from django.http import HttpResponse

def remind_user_state(request):
 res = HttpResponse()
 # 쿠키의 만료시간을 적절하게 부여하고 secure 및 httpOnly 옵션을 활성화 한다.
 res.set_cookie('rememberme', 1, max_age=60*60, secure=True, httponly=True)
 return res
