# Python 시큐어코딩 가이드 2022 — 입력데이터 검증 및 표현 10 LDAP 삽입 (unsafe, 들여쓰기 복구)
from ldap3 import Connection, Server, ALL
from django.shortcuts import render

config = {
    "bind_dn": "cn=read-only-admin,dc=example,dc=com",
    "password": "password",
}

def ldap_query(request):
    search_keyword = request.POST.get('search_keyword', '')

    dn = config['bind_dn']
    password = config['password']
    address = 'ldap.badSoruce.com'
    server = Server(address, get_info=ALL)
    conn = Connection(server, user=dn, password=password, auto_bind=True)

    # 사용자 입력을 필터링 하지 않는 경우 공격자의 권한 상승으로
    # 이어질 수 있다
    search_str = '(&(objectclass=%s))' % search_keyword

    conn.search(
        'dc=company,dc=com',
        search_str,
        attributes=['sn', 'cn', 'address', 'mail', 'mobile', 'uid'],
    )

    return render(request, '/ldap_query_response.html', {'ldap': conn.entries})
