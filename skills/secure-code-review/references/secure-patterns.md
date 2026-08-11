# Python 보안 점검 실전 패턴

## 목차

1. SQL 삽입
2. 코드 삽입
3. 경로 조작
4. XSS
5. 운영체제 명령어 삽입
6. 파일 업로드
7. Open Redirect
8. XML 외부 개체
9. CSRF
10. SSRF
11. 인증과 인가
12. 비밀정보와 암호화
13. 난수와 토큰
14. 패스워드 저장
15. TLS 인증서 검증
16. 쿠키와 세션
17. TOCTOU와 임시파일
18. 오류 처리
19. 안전하지 않은 역직렬화
20. 자원 제한과 종료 조건

예시는 판정과 수정 방향을 보여 주는 최소 패턴이다. 실제 리뷰에서는 외부 입력의 출처, 프레임워크 기본값, 호출 경로, 배포 설정을 함께 확인한다.

## 1. SQL 삽입

**Bad**

```python
name = request.GET["name"]
cursor.execute(f"SELECT * FROM member WHERE name = '{name}'")
```

**Good - DB-API 매개변수 바인딩**

```python
name = request.GET["name"]
cursor.execute("SELECT * FROM member WHERE name = %s", (name,))
```

**Good - Django ORM**

```python
members = Member.objects.filter(name=request.GET["name"])
```

판정 포인트:

- 값뿐 아니라 테이블명, 정렬 컬럼, 방향 같은 식별자도 외부 입력으로 조립되는지 확인한다.
- 식별자는 바인딩할 수 없는 경우가 많으므로 명시적 allowlist로 내부 상수에 매핑한다.
- 문자열 escaping을 매개변수 바인딩의 대체물로 인정하지 않는다.

## 2. 코드 삽입

**Bad**

```python
expression = request.POST["expression"]
result = eval(expression)
```

**Good - 허용 연산을 명시적으로 매핑**

```python
OPERATIONS = {
    "add": lambda a, b: a + b,
    "subtract": lambda a, b: a - b,
}

operation = request.POST["operation"]
if operation not in OPERATIONS:
    raise ValueError("unsupported operation")
result = OPERATIONS[operation](left, right)
```

판정 포인트:

- `eval`, `exec`, `compile`, 동적 import, 템플릿 expression, plugin loader까지 추적한다.
- 단순 정규식 필터로 Python 문법 전체를 안전하게 제한할 수 있다고 가정하지 않는다.
- JSON/숫자/리터럴만 필요하면 전용 parser를 사용한다. `ast.literal_eval`도 입력 크기 제한이 필요하다.

## 3. 경로 조작

**Bad**

```python
filename = request.GET["file"]
return Path("/srv/reports", filename).read_bytes()
```

**Good - 기준 디렉터리 내부인지 검증**

```python
BASE = Path("/srv/reports").resolve()
candidate = (BASE / request.GET["file"]).resolve()
if BASE not in candidate.parents:
    raise PermissionError("invalid path")
return candidate.read_bytes()
```

**Good - 사용자 입력을 실제 경로와 분리**

```python
REPORTS = {"monthly": BASE / "monthly.pdf", "yearly": BASE / "yearly.pdf"}
path = REPORTS.get(request.GET["report"])
if path is None:
    raise LookupError("unknown report")
```

판정 포인트:

- `../` 문자열 제거만으로는 절대경로, URL encoding, symlink, 대소문자·플랫폼 차이를 막지 못한다.
- 민감 파일은 ID→서버 내부 경로 매핑을 우선한다.
- symlink 경쟁조건이 중요하면 열린 file descriptor를 기준으로 처리하는 설계를 검토한다.

## 4. XSS

**Bad - HTML 문자열 직접 조립**

```python
return HttpResponse(f"<h1>Hello {request.GET['name']}</h1>")
```

**Good - autoescape가 켜진 템플릿 사용**

```python
return render(request, "hello.html", {"name": request.GET["name"]})
```

```html
<h1>Hello {{ name }}</h1>
```

판정 포인트:

- HTML, attribute, JavaScript, CSS, URL은 서로 다른 출력 문맥이다.
- `safe`, `mark_safe`, Jinja `|safe`, autoescape 해제의 호출자를 추적한다.
- HTML sanitizer는 허용 태그·속성·URL scheme 정책과 버전을 확인한다.

## 5. 운영체제 명령어 삽입

**Bad**

```python
host = request.GET["host"]
subprocess.run(f"ping -c 1 {host}", shell=True)
```

**Good**

```python
host = ipaddress.ip_address(request.GET["host"])
subprocess.run(
    ["/sbin/ping", "-c", "1", str(host)],
    shell=False,
    check=True,
    timeout=5,
)
```

판정 포인트:

- `shell=False`와 인자 배열을 사용하고 executable을 절대경로 또는 신뢰 가능한 고정 값으로 제한한다.
- 환경변수, 작업 디렉터리, PATH, 실행 파일명도 공격자가 제어할 수 있는지 확인한다.
- 인자 배열은 명령 자체의 위험한 옵션 주입까지 자동으로 막지 않는다. 가능한 값은 allowlist로 제한한다.

## 6. 파일 업로드

**Bad**

```python
upload = request.FILES["file"]
with open(Path(STATIC_ROOT) / upload.name, "wb") as output:
    for chunk in upload.chunks():
        output.write(chunk)
```

**Good - 이름 분리, 크기 제한, 비공개 저장**

```python
upload = request.FILES["file"]
if upload.size > 5 * 1024 * 1024:
    raise ValueError("file too large")
if upload.content_type not in {"image/png", "image/jpeg"}:
    raise ValueError("unsupported type")

server_name = f"{secrets.token_hex(16)}.bin"
destination = PRIVATE_UPLOAD_ROOT / server_name
with destination.open("xb") as output:
    for chunk in upload.chunks():
        output.write(chunk)
```

판정 포인트:

- 원본 파일명, 확장자, 브라우저 제공 MIME만 신뢰하지 않는다. 허용 형식은 실제 decoder로 검증한다.
- 업로드 디렉터리는 실행·정적 서비스 경로와 분리하고 최소 권한을 적용한다.
- 압축 해제 시 zip slip, 압축 폭탄, 파일 개수와 총 해제 크기를 제한한다.

## 7. Open Redirect

**Bad**

```python
return redirect(request.GET.get("next", "/"))
```

**Good - Django host/scheme 검증**

```python
from django.utils.http import url_has_allowed_host_and_scheme

target = request.GET.get("next", "/")
if not url_has_allowed_host_and_scheme(
    target,
    allowed_hosts={request.get_host()},
    require_https=request.is_secure(),
):
    target = "/"
return redirect(target)
```

판정 포인트:

- `//evil.example`, scheme 변형, 역슬래시, URL encoding, userinfo를 고려한다.
- 가능한 경우 URL 대신 내부 route 이름 또는 목적지 ID를 받는다.

## 8. XML 외부 개체

**Bad**

```python
from lxml import etree

document = etree.fromstring(request.body)
```

**Good**

```python
from defusedxml.lxml import fromstring

document = fromstring(request.body)
```

또는 사용하는 parser에서 DTD, entity resolution, network access를 명시적으로 금지한다. 입력 크기와 중첩 깊이도 제한한다.

## 9. CSRF

**Bad**

```python
@csrf_exempt
def change_email(request):
    if request.method == "POST":
        request.user.email = request.POST["email"]
        request.user.save()
```

**Good**

```python
@login_required
@require_POST
def change_email(request):
    # Django CSRF middleware and template token remain enabled.
    request.user.email = request.POST["email"]
    request.user.save(update_fields=["email"])
```

판정 포인트:

- 상태 변경을 GET으로 제공하지 않는다.
- API가 cookie 인증을 쓰면 JSON이어도 CSRF 대상일 수 있다.
- SameSite는 방어 계층이지 token 검증의 보편적 대체물이 아니다.

## 10. SSRF

**Bad**

```python
url = request.GET["url"]
response = requests.get(url)
```

**Good - 목적지를 서버가 결정**

```python
ENDPOINTS = {
    "billing": "https://billing.example.com/status",
    "inventory": "https://inventory.example.com/status",
}
url = ENDPOINTS[request.GET["service"]]
response = requests.get(url, timeout=(2, 5), allow_redirects=False)
```

판정 포인트:

- 가능하면 완전한 URL을 입력받지 말고 목적지 ID를 내부 URL에 매핑한다.
- URL 허용이 불가피하면 scheme/host/port를 제한하고 DNS 결과의 private, loopback, link-local, metadata 대역을 차단한다.
- redirect마다 다시 검증하고 DNS 검증 결과와 실제 연결 대상 간 차이(rebinding)를 고려한다.

## 11. 인증과 인가

**Bad - 로그인만 확인하고 객체 소유권은 확인하지 않음**

```python
@login_required
def download_invoice(request, invoice_id):
    invoice = Invoice.objects.get(pk=invoice_id)
    return FileResponse(invoice.file.open("rb"))
```

**Good - 조회 자체에 권한 조건 포함**

```python
@login_required
def download_invoice(request, invoice_id):
    invoice = get_object_or_404(
        Invoice,
        pk=invoice_id,
        customer=request.user,
    )
    return FileResponse(invoice.file.open("rb"))
```

판정 포인트:

- URL을 숨기거나 클라이언트가 보낸 role을 검사하는 것을 인가로 인정하지 않는다.
- 목록, 상세, 수정, 삭제, export, batch endpoint 모두 같은 객체 수준 정책을 적용한다.
- 실패 시 fail-closed가 되는지 확인한다.

## 12. 비밀정보와 암호화

**Bad**

```python
API_KEY = "live-secret-value"
cipher = AES.new(key, AES.MODE_ECB)
```

**Good**

```python
api_key = os.environ["SERVICE_API_KEY"]
cipher = AESGCM(key)
nonce = os.urandom(12)
ciphertext = cipher.encrypt(nonce, plaintext, associated_data)
```

판정 포인트:

- 환경변수 사용만으로 비밀 관리가 끝나지 않는다. 저장소, CI 로그, process dump, rotation, 접근권한을 확인한다.
- 암호화에는 인증된 암호(AEAD)를 우선하고 nonce 재사용을 금지한다.
- 키와 ciphertext를 같은 위치·권한으로 저장하면 보호 효과가 제한된다.

## 13. 난수와 토큰

**Bad**

```python
reset_token = str(random.randint(100000, 999999))
```

**Good**

```python
reset_token = secrets.token_urlsafe(32)
```

토큰은 짧은 만료시간, 단회 사용, 서버 측 목적·사용자 바인딩, 안전한 비교를 함께 적용한다.

## 14. 패스워드 저장

**Bad**

```python
password_hash = hashlib.sha256(password.encode()).hexdigest()
```

**Good - 프레임워크 비밀번호 API**

```python
from django.contrib.auth.hashers import make_password, check_password

encoded = make_password(password)
is_valid = check_password(candidate, encoded)
```

판정 포인트:

- 단순 salt + 빠른 hash도 충분하지 않다. 검증된 password KDF와 비용 설정을 사용한다.
- 비밀번호 정책과 brute-force 방어, reset token 보호도 함께 확인한다.

## 15. TLS 인증서 검증

**Bad**

```python
requests.get(url, verify=False)
```

**Good**

```python
requests.get(url, timeout=(2, 5))
```

사설 CA가 필요하면 `verify`에 신뢰할 CA bundle 경로를 제공한다. 경고 숨기기는 검증 복구가 아니다.

## 16. 쿠키와 세션

**Bad**

```python
response.set_cookie("session", token)
```

**Good**

```python
response.set_cookie(
    "session",
    token,
    secure=True,
    httponly=True,
    samesite="Lax",
    max_age=3600,
)
```

판정 포인트:

- 세션 ID 외의 개인정보·권한 정보를 서명/암호화 없이 쿠키에 저장하지 않는다.
- 로그인·권한 상승 시 session rotation, 로그아웃 시 무효화, 서버 측 만료를 확인한다.

## 17. TOCTOU와 임시파일

**Bad**

```python
name = tempfile.mktemp()
with open(name, "w") as output:
    output.write(data)
```

**Good**

```python
with tempfile.NamedTemporaryFile(mode="w", delete=True) as output:
    output.write(data)
    output.flush()
    process(output.name)
```

민감한 동작에서 `exists()` 확인 후 `open()`하는 분리된 절차를 피하고 원자적 생성, exclusive open, lock 또는 트랜잭션을 사용한다.

## 18. 오류 처리

**Bad**

```python
try:
    authorize(user, resource)
except Exception:
    pass
perform_sensitive_action(resource)
```

**Good**

```python
try:
    authorize(user, resource)
except AuthorizationError:
    logger.info("authorization denied", extra={"user_id": user.id})
    raise PermissionDenied
perform_sensitive_action(resource)
```

판정 포인트:

- 보안 검사가 실패할 때 동작을 계속하는 fail-open을 찾는다.
- 사용자 응답에는 일반 오류를, 내부 로그에는 필요한 진단정보를 남기되 비밀값과 개인정보는 가린다.
- 광범위한 예외 처리는 경계 계층에서만 신중히 사용한다.

## 19. 안전하지 않은 역직렬화

**Bad**

```python
state = pickle.loads(base64.b64decode(request.POST["state"]))
```

**Good**

```python
state = json.loads(request.POST["state"])
if not isinstance(state, dict) or set(state) - {"page", "filters"}:
    raise ValueError("invalid state")
```

판정 포인트:

- `pickle`, `dill`, `shelve`, `marshal`, unsafe YAML loader는 신뢰 경계 밖 데이터에 사용하지 않는다.
- 서명된 pickle도 기밀성을 제공하지 않으며 키 유출 시 코드 실행 위험이 돌아온다. 데이터 전용 format과 schema 검증을 선호한다.

## 20. 자원 제한과 종료 조건

**Bad**

```python
while fetch_status(job_id) != "done":
    time.sleep(1)
```

**Good**

```python
deadline = time.monotonic() + 30
while time.monotonic() < deadline:
    if fetch_status(job_id) == "done":
        break
    time.sleep(1)
else:
    raise TimeoutError("job did not complete")
```

입력 크기, 반복 횟수, 재귀 깊이, network timeout, retry 횟수와 backoff, 동시 작업 수, 압축 해제 총량을 제한한다.
