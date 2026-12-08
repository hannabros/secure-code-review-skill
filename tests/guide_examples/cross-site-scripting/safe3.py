# Python 시큐어코딩 가이드 2022 — 입력데이터 검증 및 표현 4 크로스사이트 스크립트(XSS) (safe)
import html
from flask import Flask, request, render_template

@app.route('/search', methods=['POST'])
def search():
 search_keyword = request.form.get('search_keyword')

  # 동적 웹페이지 생성에 사용되는 데이터는
  # HTML 엔티티코드로 치환하여 표현해야 한다
 escape_keyword = html.escape(search_keyword)
 return render_template('search.html', search_keyword=escape_keyword)
