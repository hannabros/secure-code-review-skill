# Python 시큐어코딩 가이드 2022 — 캡슐화 2 제거되지 않고 남은 디버그 코드 (unsafe)
from flask import Flask

app = Flask(__name__)
# 디버그 모드 설정 방법1
app.debug = True

@app.route('/')
def hello_world():
 return 'Hello World!'

if __name__ == '__main__':
 app.run()
 # 디버그 모드 설정 방법2
 app.run(debug=True)
