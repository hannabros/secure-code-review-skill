# Python 시큐어코딩 가이드 2022 — 입력데이터 검증 및 표현 16 포맷 스트링 삽입 (unsafe)
from django.shortcuts import render
AUTHENTICATE_KEY = 'Passw0rd'

def make_user_message(request):
 user_info = get_user_info(request.POST.get('user_id', ''))

 format_string = request.POST.get('msg_format', '')
 # 내부의 민감한 정보가 외부로 노출될 수 있다.
 # 사용자가 입력한 문자열을 포맷 문자열로 사용하고 있어 안전하지 않다
 message = format_string.format(user=user_info)

 return render(request, '/user_page.html', {'message':message})
