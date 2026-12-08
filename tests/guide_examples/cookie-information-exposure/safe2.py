# Python 시큐어코딩 가이드 2022 — 보안기능 12 사용자 하드디스크에 저장되는 쿠키를 통한 정보 노출 (safe)
from django.http import HttpResponse
from django.conf.global_settings import (
  SESSION_COOKIE_AGE,
  SESSION_COOKIE_HTTPONLY,
  SESSION_COOKIE_HTTPONLY,
)

"""
# settings.py
SESSION_COOKIE_AGE = 60 * 60 * 24 * 14
SESSION_COOKIE_HTTPONLY = True
SESSION_COOKIE_SECURE = True
"""

def remind_user_state(request):
  res = HttpResponse()
  # 서버 세팅(setting.py)에서 default로 쿠키 옵션을 설정한 상태
  res.set_cookie(
    "rememerme",
    1,
    max_age=SESSION_COOKIE_AGE,
    secure=SESSION_COOKIE_HTTPONLY,
    httponly=SESSION_COOKIE_HTTPONLY,
  )
  return res
