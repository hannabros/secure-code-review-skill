# Python 시큐어코딩 가이드 2022 — 보안기능 3 중요한 자원에 대한 잘못된 권한 설정 (unsafe)
import os

def write_file():
 # 모든 사용자가 읽기, 쓰기, 실행 권한을 가지게 된다.
 os.chmod('/root/system_config', 0o777)

 with open("/root/system_config", 'w') as f:
  f.write("your config is broken")
