# Python 시큐어코딩 가이드 2022 — 에러처리 1 오류 메시지 정보노출 (safe)
# config/urls.py
from django.conf.urls import handler400, handler403, handler404, handler500

# 사용자 정의 에러 페이지를 지정하고
# views.py에 사용자 정의 에러 페이지에 대한 코드를 구현하여 사용한다
handler400 = "blog.views.error400"
handler403 = "blog.views.error403"
handler404 = "blog.views.error404"
handler500 = "blog.views.error500"
