# Python 시큐어코딩 가이드 2022 — 보안기능 11 부적절한 인증서 유효성 검증 (unsafe)
import os
import socket
import ssl

HOST, PORT = "127.0.0.1", 7917

def connect_with_server():

  with socket.socket(socket.AF_INET, socket.SOCK_STREAM, 0) as sock:
    # 보안 정책 수동 설정
    context = ssl.SSLContext()

    # SSLContext 생성자를 직접 호출할 때, CERT_NONE이 기본값
    # 상대방을 인증하지 않기 때문에 통신하고자하는 서버의 신뢰성을 보장할 수 없음
    context.verify_mode = ssl.CERT_NONE

    with context.wrap_socket(sock) as ssock:
      try:
         ssock.connect((HOST, PORT))
         ssock.send("Hello I'm a vulnerable client :)".encode("utf-8"))
         data = ssock.recv(1024).decode("utf-8")
         print(f">> server from ({HOST}, {PORT}): {data}\n")
      finally:
         ssock.close()
