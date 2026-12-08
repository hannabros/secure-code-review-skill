# Python 시큐어코딩 가이드 2022 — 보안기능 4 취약한 암호화 알고리즘 사용 (safe)
import hashlib

def make_sha256(plain_text):
 # 안전한 sha-256 해시함수 사용
 hash_text = hashlib.sha256(plain_text.encode('utf-8')).hexdigest()

 return hash_text
