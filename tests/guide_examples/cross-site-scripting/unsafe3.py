# Python 시큐어코딩 가이드 2022 — 입력데이터 검증 및 표현 4 크로스사이트 스크립트(XSS) (unsafe)
from flask import Flask, request, render_template

@app.route('/search', methods=['POST'])
def search():
  search_keyword = request.form.get('search_keyword')
  # 사용자의 입력을 아무런 검증 또는 치환 없이 동적 웹페이지에 사용하고 있어
  # XSS 공격이 발생할 수 있다
  return render_template('search.html', search_keyword=search_keyword)
