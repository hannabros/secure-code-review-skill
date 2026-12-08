# Python 시큐어코딩 가이드 2022 — 시간 및 상태 2 종료되지 않는 반복문 또는 재귀 함수 (safe)
def factorial(num):
 # 재귀함수 사용 시에는 탈출 조건을 명시해야 한다.
 if (num == 0):
  return 1
 else:
  return num * factorial(num - 1)

if __name__ == '__main__':
 itr = 5
result = factorial(itr)
print(str(itr) + ' 팩토리얼 값은 : ' + str(result))
