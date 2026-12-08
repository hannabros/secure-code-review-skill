# Python 시큐어코딩 가이드 2022 — 시간 및 상태 1 경쟁조건: 검사시점과 사용시점(TOCTOU) (safe)
import os
import io
import datetime
import threading

lock = threading.Lock()
def write_shared_file(filename, content):
 # lock을 이용하여 여러 사용자가 동시에 파일에 접근하지 못하도록 제한
 with lock:
  if os.path.isfile(filename) is True:
   f = open(filename, 'w')
   f.seek(0, io.SEEK_END)
   f.write(content)
   f.close()

def start():
 filename = './temp.txt'
 content = f"start time is {datetime.datetime.now()}"
 my_thread = threading.Thread(target=write_shared_file, args=(filename, content))
 my_thread.start()
