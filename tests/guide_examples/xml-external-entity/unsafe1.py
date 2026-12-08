# Python 시큐어코딩 가이드 2022 — 입력데이터 검증 및 표현 8 부적절한 XML 외부 개체 참조 (unsafe, 들여쓰기 복구)
from xml.sax import make_parser
from xml.sax.handler import feature_external_ges
from xml.dom.pulldom import parseString, START_ELEMENT
from django.shortcuts import render
from .model import comments

def get_xml(request):
    if request.method == "GET":
        data = comments.objects.all()
        com = data[0].comment
        return render(request, '/xml_view.html', {'com': com})

    elif request.method == "POST":
        parser = make_parser()
        # 외부 일반 엔티티를 포함하는 설정을 True로 적용할 경우 취약하다
        parser.setFeature(feature_external_ges, True)
        doc = parseString(request.body.decode('utf-8'), parser=parser)
        for event, node in doc:
            if event == START_ELEMENT and node.tagName == "foo":
                doc.expandNode(node)
                text = node.toxml()
                comments.objects.filter(id=1).update(comment=text)
