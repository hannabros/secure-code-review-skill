# Python 시큐어코딩 가이드 2022 — 보안기능 2 부적절한 인가 (unsafe, 들여쓰기 복구)
from django.shortcuts import render
from .model import Content

def delete_content(request):
    action = request.POST.get('action', '')
    content_id = request.POST.get('content_id', '')
    # 작업 요청을 하는 사용자의 권한 확인 없이 delete를 수행
    if action is not None and action == "delete":
        Content.objects.filter(id=content_id).delete()
        return render(request, '/success.html')
    else:
        return render(request, '/error.html', {'error': '접근 권한이 없습니다.'})
