# Python 시큐어코딩 가이드 2022 — 보안기능 2 부적절한 인가 (safe)
from django.contrib.auth.decorators import login_required, permission_required
from django.shortcuts import render
from .model import Content

@login_required
# 해당 기능을 수행할 권한이 있는지 확인
@permission_required('content.delete', raise_exception=True)
def delete_content(request):
 action = request.POST.get('action', '')
content_id = request.POST.get('content_id', '')

if action is not None and action == "delete":
 Content.objects.filter(id=content_id).delete()
 return render(request, '/success.html')
else:
 return render(request, '/error.html', {'error':'삭제 실패'})
