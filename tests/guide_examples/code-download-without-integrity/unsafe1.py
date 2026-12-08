# Python 시큐어코딩 가이드 2022 — 보안기능 15 무결성 검사없는 코드 다운로드 (unsafe, 들여쓰기 복구)
import requests

def execute_remote_code():
    # 신뢰할 수 없는 사이트에서 코드를 다운로드
    url = "https://www.somewhere.com/storage/code.py"

    # 원격 코드 다운로드
    file = requests.get(url)
    remote_code = file.content

    file_name = 'save.py'
    with open(file_name, 'wb') as f:
        f.write(file.content)
