# Python 시큐어코딩 가이드 2022 — 캡슐화 3 Public 메소드로부터 반환된 Private 배열 (unsafe)
class UserObj:
 __private_variable = []
 def __init__(self):
  pass

 # private 배열을 리턴하는 public 메소드를 사용하는 경우 취약함
 def get_private_member(self):
  return self.__private_variable
