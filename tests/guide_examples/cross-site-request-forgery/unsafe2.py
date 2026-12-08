# Python 시큐어코딩 가이드 2022 — 입력데이터 검증 및 표현 11 크로스사이트 요청 위조(CSRF) (unsafe)
from django.shortcuts import render
from django.views.decorators.csrf import csrf_exempt

# csrf.exempt 데코레이터로 미들웨어에서 보호되는 CSRF 기능을 해제한다
@csrf.exempt
def pay_to_point(request):
 user_id = request.POST.get('user_id', '')
 pay = request.POST.get('pay', '')
 product_info = request.POST.get('product_info', '')

 ret = handle_pay(user_id, pay, product_info)

 return render(request, '/view_wallet.html', {'wallet':ret})
