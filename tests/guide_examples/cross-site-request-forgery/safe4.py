# Python 시큐어코딩 가이드 2022 — 입력데이터 검증 및 표현 11 크로스사이트 요청 위조(CSRF) (safe)
from flask import Flask
from flask_wtf.csrf import CSRFProtect

# CSRF 설정 추가
csrf = CSRFProtect(app)
app = Flask(__name__)
app.config['SECRET_KEY'] = os.environ.get('SECRET_KEY')
csrf.init_app(app)
