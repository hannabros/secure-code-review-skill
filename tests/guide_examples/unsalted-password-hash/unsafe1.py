# Python 시큐어코딩 가이드 2022 — 보안기능 14 솔트 없이 일방향 해시 함수 사용 (unsafe)
import hashlib

def get_hash_from_pwd(pw):
 # salt 없이 생성된 해시값은 강도가 약해 취약하다
 h = hashlib.sha256(pw.encode())

 return h.digest()
