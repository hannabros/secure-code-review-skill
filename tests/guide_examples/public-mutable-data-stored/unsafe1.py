# Python 시큐어코딩 가이드 2022 — 캡슐화 4 Private 배열에 Public 데이터 할당 (unsafe)
class UserObj:
 __private_variable = []
 def __init__(self):
  pass

 # private 배열에 외부 값을 바로 대입하는 public 메소드를 사용하는
 # 경우 취약하다
 def set_private_member(self, input_list):
  self.__private_variable = input_list
