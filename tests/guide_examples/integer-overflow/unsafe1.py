# Python 시큐어코딩 가이드 2022 — 입력데이터 검증 및 표현 14 정수형 오버플로우 (unsafe)
import numpy as np

def handle_data(number, pow):
 res = np.power(number, pow, dtype=np.int64)
 # 64비트를 넘어서는 숫자와 지수가 입력될 경우 오버플로우가 발생해 결과값이 0이 된다
 return res
