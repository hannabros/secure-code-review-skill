# Python 시큐어코딩 가이드 2022 — 코드오류 2 부적절한 자원 해제 (safe)
# with 절을 빠져나갈 때 f를 시스템에 반환
with open('config.cfg') as f:
 print(f.read())
