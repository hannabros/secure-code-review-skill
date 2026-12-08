# Python 시큐어코딩 가이드 2022 — 코드오류 2 부적절한 자원 해제 (safe)
def get_config():
 lines = None
 try:
  f = open('config.cfg')
  lines = f.readlines()
  # 예외 발생 상황 가정
  raise Exception("Throwing the exception!")
 except Exception as e:
  ...
 finally:
  # try 절에서 할당한 자원은
  # finally 절에서 시스템에 반환을 해야 한다
  f.close()
  return lines
