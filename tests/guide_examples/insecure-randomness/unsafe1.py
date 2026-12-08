# Python 시큐어코딩 가이드 2022 — 보안기능 8 적절하지 않은 난수 값 사용 (unsafe)
import random

def get_otp_number():
 random_str = ''
 # 시스템 현재 시간 값을 시드로 사용하고 있으며, 주요 보안 기능을 위한
 # 난수로 안전하지 않다
 for i in range(6):
  random_str += str(random.randrange(10))

 return random_str
