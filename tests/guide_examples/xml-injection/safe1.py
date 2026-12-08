# Python 시큐어코딩 가이드 2022 — 입력데이터 검증 및 표현 9 XML 삽입 (safe)
from django.shortcuts import render
from lxml import etree

def parse_xml(request):
 user_name = request.POST.get('user_name', '')

 parser = etree.XMLParser(resolve_entities=False)
 tree = etree.parse('user.xml', parser)
 root = tree.getroot()

# 외부 입력값을 paramname으로 인자화 해서 사용
query = '/collection/users/user[@name = $paramname]/home/text()'
elmts = root.xpath(query, paramname=user_name)
return render(request, 'parse_xml.html', {'xml_element':elmts})
