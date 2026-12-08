# Python 시큐어코딩 가이드 2022 — 보안기능 12 사용자 하드디스크에 저장되는 쿠키를 통한 정보 노출 (unsafe)
from django.http import HttpResponse

def remind_user_state(request):
 res = HttpResponse()
 # 쿠키의 만료시간을 1년으로 과도하게 길게 설정하고 있어 안전하지 않다
 res.set_cookie('rememberme', 1, max_age=60*60*24*365)
 return res
