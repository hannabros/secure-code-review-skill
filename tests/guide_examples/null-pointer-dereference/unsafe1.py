# Python 시큐어코딩 가이드 2022 — 코드오류 1 Null Pointer 역참조 (unsafe)
import os
from django.shortcuts import render
from xml.sax import make_parser
from xml.sax.handler import feature_namespaces

def parse_xml(request):
 filename = request.POST.get('filename')
 # filename의 None 체크를 하지 않아 에러 발생 가능
 if (filename.count('.') > 0):
  name, ext = os.path.splitext(filename)
 else:
  ext = ''

 if ext == ".xml":
  parser = make_parser()
  parser.setFeature(feature_namespaces, True)
  handler = Handler()
  parser.setContentHandler(handler)
  parser.parse(filename)
  result = handler.root

  return render(request, "/success.html", {"result": result})
