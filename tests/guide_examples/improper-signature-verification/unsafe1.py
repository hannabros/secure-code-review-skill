# Python 시큐어코딩 가이드 2022 — 보안기능 10 부적절한 전자서명 확인 (unsafe)
import base64
from Crypto.PublicKey import RSA
from Crypto.Hash import SHA256
from Crypto.Signature import PKCS1_v1_5 as SIGNATURE_PKCS1_v1_5
from Crypto.Cipher import PKCS1_v1_5, AES
from Crypto.Util.Padding import unpad
...

def verify_data(request):
  # 클라이언트로부터 전달받은 데이터(전자서명을 수신 처리 하지 않음)
  encrypted_code = request.POST.get("encrypted_msg", "") # 암호화된 파이썬 코드

  # 서버의 대칭키 로드 (송수신측이 대칭키를 이미 공유했다고 가정)
  with open(f"{PATH}/keys/secret_key.out", "rb") as f:
    secret_key = f.read()

  # 대칭키로 클라이언트가 전달한 파이썬 코드 복호화
  # (decrypt_with_symmetric_key 함수는 임의의 함수명으로 세부적인 복호화 과정은 생략함)
  origin_python_code = decrypt_with_symmetric_key(secret_key, encrypted_code)

  # 클라이언트로부터 전달 받은 파이썬 코드 실행
  eval(origin_python_code)

  return render(
    request,
    "/verify_success.html",
    {"result": "파이썬 코드를 실행했습니다."},
  )
