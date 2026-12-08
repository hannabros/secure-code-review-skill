# Python 시큐어코딩 가이드 2022 — 보안기능 8 적절하지 않은 난수 값 사용 (safe)
import secrets
import string

def generate_session_key():
 RANDOM_STRING_CHARS = string.ascii_letters+string.digits
 # 보안 기능과 관련된 난수는 secrets 라이브러리를 사용해야 안전하다
 return "".join(secrets.choice(RANDOM_STRING_CHARS) for i in range(32))
