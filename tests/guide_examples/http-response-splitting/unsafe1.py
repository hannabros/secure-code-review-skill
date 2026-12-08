# Python 시큐어코딩 가이드 2022 — 입력데이터 검증 및 표현 13 HTTP 응답분할 (unsafe, 들여쓰기 복구)
from django.http import HttpResponse

def route(request):
    content_type = request.POST.get('content-type')
    # 외부 입력값을 검증 또는 필터링 하지 않고
    # 응답 헤더의 값으로 포함시켜 회신한다
    res = HttpResponse()
    res['Content-Type'] = content_type
    return res
