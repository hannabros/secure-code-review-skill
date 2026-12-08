# Python 시큐어코딩 가이드 2022 — 코드오류 2 부적절한 자원 해제 (unsafe)
def get_config():
 lines = None
 try:
  f = open('config.cfg')
  lines = f.readlines()
  # 예외 발생 상황 가정
  raise Exception("Throwing the exception!")
  # try 절에서 할당한 자원이 반환(close)되기 전에
  # 예외가 발생하면 할당된 자원이 시스템에 반환되지 않음
  f.close()
  return lines
 except Exception as e:
  ...
  return ''
