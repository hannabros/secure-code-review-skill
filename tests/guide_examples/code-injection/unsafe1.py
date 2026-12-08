# Python 시큐어코딩 가이드 2022 — 입력데이터 검증 및 표현 2 코드 삽입 (unsafe)
from django.shortcuts import render

def route(request):
 # 외부에서 입력받은 값을 검증 없이 사용하면 안전하지 않다
 message = request.POST.get('message', '')

 # 외부 입력값을 검증 없이 eval 함수에 전달할 경우 의도하지 않은 코드가
 # 실행될 수 있어 위험하다
 ret = eval(message)

return render(request, '/success.html', {'data':ret})
