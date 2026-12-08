# Python 시큐어코딩 가이드 2022 — 입력데이터 검증 및 표현 7 신뢰되지 않은 URL주소로 자동접속 연결 (unsafe)
from django.shortcuts import redirect

def redirect_url(request):
 url_string = request.POST.get('url', '')
 # 사용자 입력에 포함된 URL 주소로 리다이렉트 하는 경우
 # 피싱 사이트로 접속되는 등 사용자가 피싱 공격에 노출될 수 있다
 return redirect(url_string)
