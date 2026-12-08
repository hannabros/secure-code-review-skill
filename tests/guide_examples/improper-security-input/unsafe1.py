# Python 시큐어코딩 가이드 2022 — 입력데이터 검증 및 표현 15 보안기능 결정에 사용되는 부적절한 입력값 (unsafe, 들여쓰기 복구)
from django.shortcuts import render

def init_password(request):
    # 쿠키에서 권한 정보를 가져 온다
    role = request.COOKIE['role']
    request_id = request.POST.get('user_id', '')
    request_mail = request.POST.get('user_email', '')
    # 쿠키에서 가져온 권한이 관리자인지 비교
    if role == 'admin':
        # 사용자의 패스워드 초기화 및 메일 발송 처리
        password_init_and_sendmail(request_id, request_mail)
        return render(request, '/success.html')
    else:
        return render(request, '/failed.html')
