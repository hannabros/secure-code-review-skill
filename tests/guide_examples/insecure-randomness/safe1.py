# Python 시큐어코딩 가이드 2022 — 보안기능 8 적절하지 않은 난수 값 사용 (safe)
import secrets

def get_otp_number():
 random_str = ''

 # 보안기능에 적합한 난수 생성용 secrets 라이브러리 사용
 for i in range(6):
  random_str += str(secrets.randbelow(10))

return random_str
