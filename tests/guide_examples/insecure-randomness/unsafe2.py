# Python 시큐어코딩 가이드 2022 — 보안기능 8 적절하지 않은 난수 값 사용 (unsafe)
import random
import string

def generate_session_key():
 RANDOM_STRING_CHARS = string.ascii_letters + string.digits
 # random 라이브러리를 보안 기능에 사용하면 위험하다
 return "".join(random.choice(RANDOM_STRING_CHARS) for i in range(32))
