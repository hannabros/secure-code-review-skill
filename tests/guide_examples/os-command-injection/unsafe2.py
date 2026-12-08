# Python 시큐어코딩 가이드 2022 — 입력데이터 검증 및 표현 5 운영체제 명령어 삽입 (unsafe)
import subprocess
from django.shortcuts import render

def execute_command(request):
  date = request.POST.get('date','')
  # 입력받은 파라미터를 제한하지 않아 전달된 모든 프로그램이 실행될 수 있음
  cmd_str = "cmd /c backuplog.bat " + date
  subprocess.run(cmd_str, shell=True)
  return render(request, '/success.html')
