# Python 시큐어코딩 가이드 2022 — 보안기능 4 취약한 암호화 알고리즘 사용 (unsafe)
import hashlib

def make_md5(plain_text):
 # 취약한 md5 해시함수 사용
 hash_text = hashlib.md5(plain_text.encode('utf-8')).hexdigest()

 return hash_text
