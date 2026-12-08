# Python 시큐어코딩 가이드 2022 — 입력데이터 검증 및 표현 9 XML 삽입 (unsafe, 들여쓰기 복구)
from django.shortcuts import render
from lxml import etree

def parse_xml(request):
    user_name = request.POST.get('user_name', '')

    parser = etree.XMLParser(resolve_entities=False)
    tree = etree.parse('user.xml', parser)
    root = tree.getroot()

    # 검증되지 않은 외부 입력값 user_name을 사용한 안전하지 않은
    # 질의문이 query 변수에 저장
    query = "/collection/users/user[@name='" + user_name + "']/home/text()"
    elmts = root.xpath(query)
    return render(request, 'parse_xml.html', {'xml_element': elmts})
