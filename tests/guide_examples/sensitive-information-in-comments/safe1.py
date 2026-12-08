# Python 시큐어코딩 가이드 2022 — 보안기능 13 주석문 안에 포함된 시스템 주요정보 (safe)
def user_login(id, passwd):
 # 주석문에 포함된 민감한 정보는 삭제
 result = login(id, passwd)
 return result
