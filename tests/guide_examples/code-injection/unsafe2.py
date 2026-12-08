# Python 시큐어코딩 가이드 2022 — 입력데이터 검증 및 표현 2 코드 삽입 (unsafe)
from django.shortcuts import render

def request_rest_api(request):
 function_name = request.POST.get('function_name', '')

 # 사용자에게 전달받은 함수명을 검증하지 않고 실행
 # 입력값으로 "__import__('platform').system()" 등을 입력 시
 # 시스템 정보 노출 위험이 있다
 exec('{}()'.format(function_name))

return render(request, '/success.html')
