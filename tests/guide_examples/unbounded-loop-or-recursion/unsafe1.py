# Python 시큐어코딩 가이드 2022 — 시간 및 상태 2 종료되지 않는 반복문 또는 재귀 함수 (unsafe, 들여쓰기 복구)
def factorial(num):
    # 재귀함수 탈출조건을 설정하지 않아 동작 중 에러 발생
    return num * factorial(num - 1)

if __name__ == '__main__':
    itr = 5
    result = factorial(itr)
    print(str(itr) + ' 팩토리얼 값은 : ' + str(result))
