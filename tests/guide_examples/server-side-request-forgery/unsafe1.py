# Python 시큐어코딩 가이드 2022 — 입력데이터 검증 및 표현 12 서버사이드 요청 위조 (unsafe)
from django.shortcuts import render
import requests

def call_third_party_api(request):
 addr = request.POST.get('address', '')

 # 사용자가 입력한 주소를 검증하지 않고 HTTP 요청을 보낸 후
 # 응답을 사용자에게 반환
 result = requests.get(addr).text
return render(request, '/result.html', {'result':result})
