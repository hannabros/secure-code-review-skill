# Python 시큐어코딩 가이드 2022 — 입력데이터 검증 및 표현 1 SQL 삽입 (unsafe, 들여쓰기 복구)
from django.shortcuts import render
from app.models import Member

def member_search(request):
    name = request.POST.get('name', '')

    # 입력값을 검증 없이 쿼리문 생성에 사용해 안전하지 않다
    query = "select * from member where name='" + name + "'"

    # 외부 입력값을 검증 없이 사용한 쿼리문을 raw()함수로 실행하면 안전하지 않다
    data = Member.objects.raw(query)
    return render(request, '/member_list.html', {'member_list': data})
