# Python 시큐어코딩 가이드 2022 — 입력데이터 검증 및 표현 6 위험한 형식 파일 업로드 (unsafe, 들여쓰기 복구)
from django.shortcuts import render
from django.core.files.storage import FileSystemStorage

def file_upload(request):
    if request.FILES['upload_file']:
        # 사용자가 업로드하는 파일을 검증 없이 저장하고 있어
        # 안전하지 않다
        upload_file = request.FILES['upload_file']
        fs = FileSystemStorage(location='media/screenshot', base_url='media/screenshot')
        # 업로드 하는 파일에 대한 크기, 개수, 확장자 등을 검증하지 않음
        filename = fs.save(upload_file.name, upload_file)
        return render(request, '/success.html', {'filename': filename})
    return render(request, '/error.html', {'error': '파일 업로드 실패'})
