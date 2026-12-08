# Python 시큐어코딩 가이드 2022 — 입력데이터 검증 및 표현 3 경로 조작 및 자원 삽입 (safe)
import os
from django.shortcuts import render

def get_info(request):
 request_file = request.POST.get('request_file')
 (filename, file_ext) = os.path.splitext(request_file)
 file_ext = file_ext.lower()

 # 외부 입력값으로 받은 파일 이름은 검증하여 사용한다.
if file_ext not in ['.txt', '.csv']:
 return render(request, '/error.html', {'error':'파일을 열수 없습니다.'})

# 파일 명에서 경로 조작 문자열을 필터링 한다.
filename = filename.replace('.', '')
filename = filename.replace('/', '')
filename = filename.replace('\\', '')

try:
 with open(filename + file_ext) as f:
  data = f.read()
except:
 return render(
  request, "/error.html", {"error": "파일이 존재하지 않거나 열 수 없는 파일입니다."}
 )

 return render(request, '/success.html', {'data':data})
