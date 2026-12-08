# Python 시큐어코딩 가이드 2022 — 보안기능 4 취약한 암호화 알고리즘 사용 (unsafe)
import base64
from Crypto.Cipher import DES
from Crypto.Util.Padding import pad

def get_enc_text(plain_text, key):
 # 취약함 암호화 알고리즘인 DES를 사용하여 안전하지 않음
 cipher_des = DES.new(key, DES.MODE_ECB)
 encrypted_data = base64.b64encode(cipher_aes.encrypt(pad(plain_text, 32)))
 return encrypted_data.decode('ASCII')
