# Python 시큐어코딩 가이드 2022 — 입력데이터 검증 및 표현 2 코드 삽입 (safe)
from django.shortcuts import render

def route(request):
 message = request.POST.get('message', '')

 # 사용자 입력을 영문, 숫자로 제한하며, 만약 입력값 내에 특수문자가 포함되어
 # 있을 경우 에러 메시지를 반환 한다
 if message.isalnum():
  ret = eval(message)
 return render(request, '/success.html', {'data':ret})

return render(request, '/error.html')
