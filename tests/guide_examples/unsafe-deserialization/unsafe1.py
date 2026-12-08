# Python 시큐어코딩 가이드 2022 — 코드오류 3 신뢰할 수 없는 데이터의 역직렬화 (unsafe)
import pickle
from django.shortcuts import render

def load_user_object(request):
 # 사용자로부터 입력받은 알 수 없는 데이터를 역직렬화
 pickled_userinfo = pickle.dump(request.POST.get('userinfo', ''))
 # 역직렬화(unpickle)
 user_obj = pickle.loads(pickled_userinfo)
 return render(request, '/load_user_obj.html', {'obj':user_obj})
