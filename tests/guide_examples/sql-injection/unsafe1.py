# Python 시큐어코딩 가이드 2022 — 입력데이터 검증 및 표현 1 SQL 삽입 (unsafe, 들여쓰기 복구)
from django.shortcuts import render
from django.db import connection

def update_board(request):
    dbconn = connection

    with dbconn.cursor() as curs:
        # 외부로부터 입력받은 값을 검증 없이 사용할 경우 안전하지 않다
        name = request.POST.get('name', '')
        content_id = request.POST.get('content_id', '')

        # 사용자의 검증되지 않은 입력값을 사용해 동적 쿼리문 생성
        sql_query = "update board set name='" + name + "' where content_id='" + content_id + "'"

        # 외부 입력값이 검증 없이 쿼리로 포함되어 안전하지 않다
        curs.execute(sql_query)
        dbconn.commit()

        return render(request, '/success.html')
