# Python 시큐어코딩 가이드 2022 — 보안기능 7 충분하지 않은 키 길이 사용 (unsafe, 들여쓰기 복구)
from Crypto.PublicKey import RSA, DSA, ECC
from tinyec import registry
import secrets

def make_rsa_key_pair():
    # RSA키 길이를 2048 비트 이하로 설정하는 경우 안전하지 않음
    private_key = RSA.generate(1024)
    public_key = private_key.publickey()

def make_ecc():
    # ECC의 키 길이를 224비트 이하로 설정하는 경우 안전하지 않음
    ecc_curve = registry.get_curve('secp192r1')
    private_key = secrets.randbelow(ecc_curve.field.n)
    public_key = private_key * ecc_curve.g
