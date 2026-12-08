# Python 시큐어코딩 가이드 2022 — 입력데이터 검증 및 표현 3 경로 조작 및 자원 삽입 (unsafe, 들여쓰기 복구)
import os
from django.shortcuts import render

def get_info(request):
    # 외부 입력값으로부터 파일명을 입력 받는다
    request_file = request.POST.get('request_file')
    (filename, file_ext) = os.path.splitext(request_file)
    file_ext = file_ext.lower()

    if file_ext not in ['.txt', '.csv']:
        return render(request, '/error.html', {'error': '파일을 열 수 없습니다.'})

    # 입력값을 검증 없이 파일 처리에 사용했다
    with open(request_file) as f:
        data = f.read()

    return render(request, '/success.html', {'data': data})
