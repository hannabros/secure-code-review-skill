# Python 시큐어코딩 가이드 2022 — 보안기능 4 취약한 암호화 알고리즘 사용 (safe)
import base64
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad

def get_enc_text(plain_text, key, iv):
 # 안전한 알고리즘인 AES 를 사용하여 안전함.
 cipher_aes = AES.new(key, AES.MODE_CBC, iv)
 encrypted_data = base64.b64encode(cipher_aes.encrypt(pad(plain_text, 32)))

 return encrypted_data.decode('ASCII')
