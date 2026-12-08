# Python 시큐어코딩 가이드 2022 — API 오용 1 DNS lookup에 의존한 보안결정 (safe)
import socket

def is_trust(host_domain_name):
 trusted = False
 trusted_ip = "192.168.10.7"
 # 실제 서버의 IP 주소를 비교하여 DNS 변조에 대응
 dns_resolved_ip = socket.gethostbyname(host_domain_name)

 if trusted_ip == dns_resolved_ip:
  trusted = True
 return trusted
