# Python 시큐어코딩 가이드 2022 — 입력데이터 검증 및 표현 10 LDAP 삽입 (safe)
from ldap3 import Connection, Server, ALL
from ldap3.utils.conv import escape_filter_chars
from django.shortcuts import render

config = {
 "bind_dn": "cn=read-only-admin,dc=example,dc=com",
 "password": "password",
}

def ldap_query(request):
 search_keyword = request.POST.get('search_keyword','')

 dn = config['bind_dn']
 password = config['password']
 address = 'ldap.goodsource.com'
 server = Server(address, get_info=ALL)
 conn = Connection(server, dn, password, auto_bind=True )

 # 사용자의 입력에 필터링을 적용하여 공격에 사용될 수 있는 문자를
 # 이스케이프하고 있다
 escpae_keyword = escape_filter_chars(search_keyword)
 search_str = '(&(objectclass=%s))' % escpae_keyword

 conn.search(
  'dc=company,dc=com',
  search_str,
  attributes=['sn', 'cn', 'address', 'mail', 'mobile', 'uid'],
 )

 return render(request, '/ldap_query_response.html', {'ldap':conn.entries})
