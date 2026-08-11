# 소프트웨어 보안약점 진단가이드 2021 - 구현단계 진단 자료 (PDF 201-400쪽)

## 범위와 사용 원칙

- 원문 PDF의 물리 페이지 201-400만 분석했다. 페이지 표기는 PDF 뷰어 기준이다.
- 원문 예제는 주로 Java/C#/C이므로 아래 코드는 의미와 진단 포인트를 보존해 Python으로 각색했다. 따라서 "가이드 원문 코드의 직역"이 아니라 Python 보안 리뷰 스킬용 예시다.
- 판정은 위험 API 존재만으로 끝내지 않고 `외부 입력(source) -> 검증/정규화 -> 위험 동작(sink)`의 실제 데이터 흐름과 보호 통제를 확인한다.
- 400쪽에서 시작하는 "반복된 인증시도 제한 기능 부재"는 다음 페이지로 이어지므로 이 파일에는 400쪽에서 확인되는 개요만 반영했다.

## 빠른 인덱스

| 구분 | 약점 | PDF 페이지 |
|---|---|---:|
| 입력값 검증 및 표현 | 경로 조작 및 자원 삽입 | 201-210 |
| 입력값 검증 및 표현 | 크로스사이트 스크립트(XSS) | 211-222 |
| 입력값 검증 및 표현 | 운영체제 명령어 삽입 | 223-231 |
| 입력값 검증 및 표현 | 위험한 형식 파일 업로드 | 232-238 |
| 입력값 검증 및 표현 | 신뢰되지 않는 URL 주소로 자동접속 연결 | 239-243 |
| 입력값 검증 및 표현 | 부적절한 XML 외부개체 참조(XXE) | 244-250 |
| 입력값 검증 및 표현 | XML 삽입 | 251-263 |
| 입력값 검증 및 표현 | LDAP 삽입 | 264-271 |
| 입력값 검증 및 표현 | 크로스사이트 요청 위조(CSRF) | 272-275 |
| 입력값 검증 및 표현 | 서버사이드 요청 위조(SSRF) | 276-283 |
| 입력값 검증 및 표현 | HTTP 응답분할 | 284-289 |
| 입력값 검증 및 표현 | 정수형 오버플로우 | 290-296 |
| 입력값 검증 및 표현 | 보안기능 결정에 사용되는 부적절한 입력값 | 297-302 |
| 입력값 검증 및 표현 | 메모리 버퍼 오버플로우 | 303-308 |
| 입력값 검증 및 표현 | 포맷 스트링 삽입 | 309-313 |
| 보안기능 | 적절한 인증 없는 중요기능 허용 | 314-318 |
| 보안기능 | 부적절한 인가 | 319-324 |
| 보안기능 | 중요한 자원에 대한 잘못된 권한 설정 | 325-329 |
| 보안기능 | 취약한 암호화 알고리즘 사용 | 330-336 |
| 보안기능 | 암호화되지 않은 중요정보 | 337-349 |
| 보안기능 | 하드코드된 중요정보 | 350-359 |
| 보안기능 | 충분하지 않은 키 길이 사용 | 360-363 |
| 보안기능 | 적절하지 않은 난수 값 사용 | 364-369 |
| 보안기능 | 취약한 비밀번호 허용 | 370-374 |
| 보안기능 | 부적절한 전자서명 확인 | 375-378 |
| 보안기능 | 부적절한 인증서 유효성 검증 | 379-381 |
| 보안기능 | 사용자 하드디스크에 저장되는 쿠키를 통한 정보 노출 | 382-385 |
| 보안기능 | 주석문 안에 포함된 시스템 주요정보 | 386-389 |
| 보안기능 | 솔트 없이 일방향 해시 함수 사용 | 390-393 |
| 보안기능 | 무결성 검사 없는 코드 다운로드 | 394-399 |
| 보안기능 | 반복된 인증시도 제한 기능 부재(부분) | 400 |

## 입력값 검증 및 표현

### 3. 경로 조작 및 자원 삽입 (PDF 201-210)

**진단:** 요청값, CLI 인자, DB 값이 파일명·디렉터리·포트 같은 자원 식별자에 들어가는 지점을 찾는다. `open`, `Path`, 압축 해제, 업로드 저장, 설정파일 접근까지 흐름을 추적하고, 기준 디렉터리로 정규화한 뒤 경계 내부인지 확인하는지 본다. 가능하면 사용자 입력 대신 서버 측 ID-파일 매핑을 사용해야 한다.

**증거:** 공격자 제어 문자열이 경로 결합 후 파일 API에 도달하고 `../`, 절대경로, 심볼릭 링크 또는 인코딩 변형을 막는 검사가 없음.

**오탐 주의:** `..` 문자열 제거만으로 안전하다고 보지 않는다. 반대로 `Path.resolve()` 결과를 기준 디렉터리와 `relative_to()`로 비교하고 심볼릭 링크 정책까지 통제하면 단순히 외부 파일명이 등장해도 취약하지 않을 수 있다.

```python
# Bad
name = request.args["file"]
return Path("/srv/help", name).read_bytes()

# Good
base = Path("/srv/help").resolve()
target = (base / request.args["file"]).resolve(strict=True)
target.relative_to(base)  # 바깥이면 ValueError
if not target.is_file():
    abort(404)
return target.read_bytes()
```

### 4. 크로스사이트 스크립트(XSS) (PDF 211-222)

**진단:** 요청 파라미터·DB 저장값이 HTML 본문, 속성, JavaScript, CSS, URL 문맥에 출력되는 흐름을 추적한다. 템플릿 자동 이스케이프가 활성화됐는지, `safe`/`Markup`/`|safe` 같은 우회가 있는지, 출력 문맥에 맞는 인코딩인지 확인한다.

**증거:** 외부 입력이 문자열 결합, 비이스케이프 렌더링 또는 DOM 실행 문맥에 삽입됨.

**오탐 주의:** 프레임워크 자동 이스케이프가 실제로 적용되는 일반 텍스트 문맥은 오탐일 수 있다. HTML 허용 기능은 단순 이스케이프 대신 검증된 sanitizer의 태그·속성 허용목록이 필요하다.

```python
# Bad
return f"<h1>{request.args['q']}</h1>"

# Good (Jinja 자동 이스케이프 유지)
return render_template("result.html", q=request.args["q"])
# result.html: <h1>{{ q }}</h1>
```

### 5. 운영체제 명령어 삽입 (PDF 223-231)

**진단:** `os.system`, `os.popen`, `subprocess.*`, 셸 스크립트 호출을 찾고 입력이 명령명 또는 인자에 도달하는지 본다. 우선 셸 호출을 제거하고, 명령 자체는 고정하며, 인자는 허용목록·형식 검증을 거쳐 배열로 전달한다.

**증거:** `shell=True` 또는 셸 문자열에 공격자 입력이 결합됨. `;`, `&&`, 파이프, 명령 치환 등 메타문자 실행 가능.

**오탐 주의:** `shell=False` 배열 호출은 셸 메타문자를 해석하지 않지만, 외부 입력으로 실행 파일 자체를 선택하거나 호출된 프로그램의 위험 옵션을 주입할 수 있으면 여전히 검토한다.

```python
# Bad
subprocess.run(f"ping -c 1 {request.args['host']}", shell=True)

# Good
host = ipaddress.ip_address(request.args["host"])
subprocess.run(["/sbin/ping", "-c", "1", str(host)], check=True,
               shell=False, timeout=5)
```

### 6. 위험한 형식 파일 업로드 (PDF 232-238)

**진단:** 확장자, MIME, 매직바이트/실제 파싱, 크기 제한, 저장 위치, 생성 파일명, 실행권한, 웹 직접 접근 여부를 함께 확인한다. 서버 생성 난수명으로 웹 루트 밖에 저장하고 필요한 형식만 재인코딩하는 것이 바람직하다.

**증거:** 원본 파일명 또는 클라이언트 MIME만 신뢰하며 실행 가능한 위치에 저장, 또는 업로드 크기 제한 없음.

**오탐 주의:** 확장자 허용목록만으로 안전하지 않다. 반대로 비공개 객체 저장소에 난수 키로 저장되고 다운로드 시 강제 첨부되며 콘텐츠 검사가 있으면 위험이 크게 줄어든다.

```python
# Bad
upload.save(Path(app.static_folder) / upload.filename)

# Good
if upload.content_length and upload.content_length > 5_000_000: abort(413)
img = Image.open(upload.stream); img.verify()
upload.stream.seek(0); img = Image.open(upload.stream).convert("RGB")
name = f"{secrets.token_hex(16)}.jpg"
img.save(Path("/srv/private/uploads") / name, format="JPEG")
```

### 7. 신뢰되지 않는 URL 주소로 자동접속 연결 (PDF 239-243)

**진단:** `redirect`, `next`, `return_url` 흐름을 찾아 외부 URL로 자동 이동 가능한지 확인한다. 상대 경로만 허용하거나 목적지를 서버 측 식별자에 매핑한다.

**증거:** 사용자 입력이 검증 없이 3xx `Location` 또는 클라이언트 리다이렉트에 사용됨.

**오탐 주의:** 같은 호스트 문자열 비교 시 `userinfo@host`, 서브도메인, 포트, 스킴 상대 URL을 놓칠 수 있다. 파싱 후 scheme/netloc을 엄격히 판정한다.

```python
# Bad
return redirect(request.args.get("next"))

# Good
nxt = urlsplit(request.args.get("next", "/"))
if nxt.scheme or nxt.netloc or not nxt.path.startswith("/"):
    abort(400)
return redirect(urlunsplit(("", "", nxt.path, nxt.query, "")))
```

### 8. 부적절한 XML 외부개체 참조(XXE) (PDF 244-250)

**진단:** 신뢰되지 않은 XML 파싱 지점을 찾고 DTD, 외부 엔티티, 네트워크·파일 접근을 비활성화했는지 확인한다. Python에서는 `defusedxml` 사용을 우선한다.

**증거:** 공격자 XML이 외부 엔티티 해석 가능한 파서에 전달되어 로컬 파일 유출, SSRF 또는 자원 고갈 가능.

**오탐 주의:** 라이브러리·버전별 기본값이 다르므로 API 이름만으로 판정하지 말고 실제 옵션과 문서를 확인한다. DTD가 업무상 필요하면 오프라인 고정 카탈로그 등 제한을 검토한다.

```python
# Bad
parser = etree.XMLParser(load_dtd=True, resolve_entities=True)
root = etree.fromstring(request.data, parser)

# Good
from defusedxml.ElementTree import fromstring
root = fromstring(request.data)
```

### 9. XML 삽입 (PDF 251-263)

**진단:** 외부 입력을 문자열 결합해 XML 요소·속성·XPath에 삽입하는지 찾는다. DOM/Element API로 노드를 만들고 XPath 변수 바인딩 또는 엄격한 허용목록을 사용한다.

**증거:** `<`, `>`, `&`, 따옴표 같은 구문 문자가 구조를 바꾸거나 XPath 조건을 우회할 수 있음.

**오탐 주의:** XML 텍스트 노드 이스케이프는 XPath 삽입 방어와 다르다. 데이터가 어느 문맥에 들어가는지 구분한다.

```python
# Bad
xml = f"<user><name>{request.form['name']}</name></user>"

# Good
root = ET.Element("user")
ET.SubElement(root, "name").text = request.form["name"]
xml = ET.tostring(root, encoding="unicode")
```

### 10. LDAP 삽입 (PDF 264-271)

**진단:** 검색 필터·DN을 문자열 결합하는 지점을 찾는다. 필터값과 DN은 각각 전용 이스케이프 함수를 쓰고, 검색 base와 속성은 서버 측에서 고정한다.

**증거:** `*`, `(`, `)`, `\\`, NUL 또는 DN 구분자가 LDAP 구문을 바꿀 수 있음.

**오탐 주의:** 일반 URL/HTML 이스케이프는 LDAP 방어가 아니다. 라이브러리의 필터용 함수와 DN용 함수도 서로 대체할 수 없다.

```python
# Bad
conn.search(BASE, f"(uid={request.args['uid']})")

# Good
from ldap3.utils.conv import escape_filter_chars
uid = escape_filter_chars(request.args["uid"])
conn.search(BASE, f"(uid={uid})", attributes=["cn", "mail"])
```

### 11. 크로스사이트 요청 위조(CSRF) (PDF 272-275)

**진단:** 로그인 세션/쿠키로 인증되는 상태 변경 요청이 서버 발급 CSRF 토큰을 검증하는지 본다. GET은 상태 변경에 쓰지 않고, 프레임워크 보호 기능과 SameSite 쿠키를 보조 통제로 사용한다.

**증거:** 공격자 사이트가 피해자 브라우저의 인증 쿠키를 자동 첨부해 중요 동작을 수행 가능.

**오탐 주의:** Authorization 헤더 기반 비브라우저 API처럼 브라우저가 자격증명을 자동 첨부하지 않는 구조는 위험 모델이 다르다. SameSite만을 절대적 방어로 간주하지 않는다.

```python
# Bad
@app.post("/email")
def change_email(): update_email(session["uid"], request.form["email"])

# Good
@app.post("/email")
@csrf.protect
def change_email(): update_email(session["uid"], request.form["email"])
```

### 12. 서버사이드 요청 위조(SSRF) (PDF 276-283)

**진단:** 외부 URL이 `requests`, `urllib`, 웹훅, 미리보기, 이미지 변환 등에 도달하는지 추적한다. 스킴·호스트·포트 허용목록, DNS 해석 결과의 사설/루프백/링크로컬 차단, 리다이렉트 재검증, 응답 크기·시간 제한을 확인한다.

**증거:** 공격자가 서버 권한으로 내부망, 클라우드 메타데이터 또는 로컬 서비스에 요청 가능.

**오탐 주의:** 문자열 기반 `localhost` 차단만으로는 IP 변형·IPv6·DNS rebinding·리다이렉트를 막지 못한다. 고정된 서버 측 URL에 값만 전달하는 경우는 데이터 흐름을 확인한다.

```python
# Bad
r = requests.get(request.args["url"])

# Good
url = urlsplit(request.args["url"])
if url.scheme != "https" or url.hostname not in {"api.example.com"}:
    abort(400)
r = requests.get(url.geturl(), allow_redirects=False, timeout=(2, 5))
```

### 13. HTTP 응답분할 (PDF 284-289)

**진단:** 외부 입력이 응답 헤더, 쿠키, 리다이렉트 위치, 다운로드 파일명에 들어가는지 찾고 CR/LF를 거부하는지 확인한다. 프레임워크 API의 버전별 검증도 확인한다.

**증거:** `\r` 또는 `\n`으로 새 헤더·응답 본문을 삽입할 수 있음.

**오탐 주의:** 현대 프레임워크가 헤더값의 개행을 예외로 거부하는 경우가 있다. 실제 사용 버전에서 보호가 보장되는지 확인한 뒤 오탐 처리한다.

```python
# Bad
response.headers["X-User"] = request.args["name"]

# Good
name = request.args["name"]
if "\r" in name or "\n" in name: abort(400)
response.headers["X-User"] = name
```

### 14. 정수형 오버플로우 (PDF 290-296)

**진단:** 길이·개수·메모리 크기·금액 계산이 고정폭 정수, C 확장, NumPy, DB 컬럼으로 넘어가는 경계를 찾는다. 연산 전 범위를 검증하고 곱셈·덧셈 결과가 목적 타입 범위에 드는지 확인한다.

**증거:** wraparound/truncation 결과가 작은 버퍼 할당, 음수 크기, 권한/금액 오류로 이어짐.

**오탐 주의:** Python `int` 자체는 임의 정밀도여서 일반 산술은 오버플로우하지 않는다. 다만 `ctypes`, `struct`, NumPy, 네이티브 모듈, 직렬화·DB 경계는 대상이다.

```python
# Bad
n = np.int32(request.args["count"])
size = n * np.int32(4096)

# Good
n = int(request.args["count"])
if not 0 <= n <= 100_000 or n > MAX_BYTES // 4096: abort(400)
size = n * 4096
```

### 15. 보안기능 결정에 사용되는 부적절한 입력값 (PDF 297-302)

**진단:** 권한, 가격, 역할, 인증 여부, 파일 접근 등 보안 결정을 쿠키·hidden field·쿼리 값으로 정하는지 찾는다. 결정 근거는 인증된 서버 측 세션과 권한 저장소에서 읽어야 한다.

**증거:** `is_admin=true`, `price=1` 같은 변조 가능한 값만 바꾸면 보안 결과가 달라짐.

**오탐 주의:** 입력값이 서명·만료·대상 바인딩된 토큰이고 서버에서 완전 검증된다면 무조건 취약하지 않다. 서명만 있고 권한 최신성 검증이 필요한지도 본다.

```python
# Bad
if request.cookies.get("role") == "admin": delete_user(uid)

# Good
actor = load_user(session["uid"])
if not actor.can("delete_user", uid): abort(403)
delete_user(uid)
```

### 16. 메모리 버퍼 오버플로우 (PDF 303-308)

**진단:** Python 자체보다 C/C++ 확장, `ctypes`, `cffi`, `struct`, 바이너리 파서에서 외부 길이와 목적 버퍼 크기를 비교한다. 복사 전 경계검사와 안전한 API 사용을 확인한다.

**증거:** 공격자 제어 길이로 고정 크기 네이티브 버퍼 경계 밖 쓰기 가능.

**오탐 주의:** 순수 Python의 `bytes`/`bytearray` 슬라이싱은 일반적으로 메모리 손상을 만들지 않는다. 네이티브 경계를 실제로 통과하는 흐름이 있어야 한다.

```python
# Bad
buf = ctypes.create_string_buffer(16)
ctypes.memmove(buf, request.data, len(request.data))

# Good
data = request.data
if len(data) > 16: abort(413)
buf = ctypes.create_string_buffer(16)
ctypes.memmove(buf, data, len(data))
```

### 17. 포맷 스트링 삽입 (PDF 309-313)

**진단:** 공격자 입력이 포맷 템플릿 자체로 사용되는지, 네이티브 printf 계열에 도달하는지 확인한다. 형식 문자열은 상수로 두고 입력은 데이터 인자로 전달하며 출력 길이를 제한한다.

**증거:** `%n`, 변환 지정자 또는 Python 포맷 필드가 예상치 않은 데이터 노출·예외·네이티브 메모리 쓰기를 유발.

**오탐 주의:** Python `print(user_input)`은 형식 해석을 하지 않는다. `logger.info(user_input)`도 C의 printf 취약점과 동일하지 않지만 로그 위조·민감정보 노출은 별도 검토한다.

```python
# Bad
message = request.args["fmt"].format(user=current_user)

# Good
message = "User request: {}".format(request.args["text"][:500])
```

## 보안기능

### 1. 적절한 인증 없는 중요기능 허용 (PDF 314-318)

**진단:** 비밀번호·연락처 변경, 결제, 관리자 기능 등 중요 엔드포인트별 인증 및 필요 시 재인증 여부를 확인한다. 라우트 보호가 중앙 미들웨어에서 적용되는지도 추적한다.

**증거:** 미인증 요청 또는 세션 식별자 없이 중요 상태 변경이 성공함.

**오탐 주의:** 데코레이터가 없어도 전역 미들웨어/게이트웨이가 보호할 수 있다. 반대로 UI에서 숨긴 것만으로는 인증이 아니다.

```python
# Bad
@app.post("/admin/reset")
def reset(): reset_account(request.form["uid"])

# Good
@app.post("/admin/reset")
@login_required
@require_recent_auth
def reset(): require_role("admin"); reset_account(request.form["uid"])
```

### 2. 부적절한 인가 (PDF 319-324)

**진단:** 인증 후 객체·기능별 권한을 서버에서 검사하는지 본다. URL/본문의 사용자·문서 ID를 바꿔 다른 객체에 접근하는 IDOR/BOLA를 특히 확인한다.

**증거:** 로그인만 하면 소유권·역할 검증 없이 임의 자원을 조회/수정 가능.

**오탐 주의:** ORM 쿼리 자체가 `owner_id=current_user.id`로 스코프되어 있으면 별도 `if`가 없어도 안전할 수 있다.

```python
# Bad
doc = Document.get(request.view_args["id"])
return doc.body

# Good
doc = Document.query.filter_by(id=id, owner_id=current_user.id).one_or_none()
if doc is None: abort(404)
return doc.body
```

### 3. 중요한 자원에 대한 잘못된 권한 설정 (PDF 325-329)

**진단:** 비밀키, 설정, 로그, 업로드 파일·디렉터리를 만들 때 OS/클라우드 권한이 최소 권한인지 확인한다. 배포 환경의 `umask`, 컨테이너 사용자, ACL도 포함한다.

**증거:** 중요 파일이 world-readable/writable 또는 서비스에 불필요한 쓰기 권한을 가짐.

**오탐 주의:** 소스의 `chmod`만 보지 말고 배포 매니페스트·마운트 권한과 최종 실효 권한을 확인한다.

```python
# Bad
path.write_text(secret); os.chmod(path, 0o777)

# Good
fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
with os.fdopen(fd, "w") as f: f.write(secret)
```

### 4. 취약한 암호화 알고리즘 사용 (PDF 330-336)

**진단:** DES, 3DES, RC2/RC4, ECB, 자체 암호, 무결성 없는 암호화를 찾는다. AEAD(AES-GCM 또는 ChaCha20-Poly1305)와 고유 nonce, 키 관리 정책을 확인한다.

**증거:** 알려진 취약 알고리즘/모드로 기밀성 또는 무결성을 보호함.

**오탐 주의:** MD5/SHA-1이 비보안 체크섬으로 쓰인 경우와 보안 목적을 구분한다. 레거시 복호화 전용 코드는 신규 암호화 경로와 분리·마이그레이션 계획을 확인한다.

```python
# Bad
cipher = DES.new(key, DES.MODE_ECB); token = cipher.encrypt(pad(data, 8))

# Good
nonce = os.urandom(12)
token = nonce + AESGCM(key).encrypt(nonce, data, associated_data)
```

### 5. 암호화되지 않은 중요정보 (PDF 337-349)

**진단:** 개인정보·인증정보·키가 평문 파일, DB, 로그, 메시지 또는 비암호화 통신에 노출되는지 확인한다. 전송 TLS와 저장 시 암호화, 로그 마스킹, 키 분리를 함께 본다.

**증거:** 공격자가 저장매체·네트워크·로그에 접근하면 중요정보를 바로 읽을 수 있음.

**오탐 주의:** 비밀번호는 복호 가능한 암호화가 아니라 전용 password hash가 원칙이다. 디스크 암호화만으로 애플리케이션/DB 침해를 모두 방어한다고 보지 않는다.

```python
# Bad
logger.info("login user=%s password=%s", user, password)
Path("profile.json").write_text(json.dumps({"ssn": ssn}))

# Good
logger.info("login user_id=%s", user_id)
ciphertext = encrypt_with_kms_data_key(ssn.encode())
store_profile(user_id, ciphertext)
```

### 6. 하드코드된 중요정보 (PDF 350-359)

**진단:** 코드, 테스트, 이미지, 설정 기본값에 비밀번호·API 키·암호키·토큰이 상수로 들어있는지 찾고 이력도 점검한다. 비밀관리 서비스와 런타임 주입을 사용한다.

**증거:** 저장소 열람만으로 유효한 자격증명을 얻거나 모든 배포가 동일 비밀을 사용함.

**오탐 주의:** 예시/테스트용 명백한 가짜 값은 운영 경로와 분리되었는지 확인한다. 공개키, 키 ID, 비밀이 아닌 식별자는 하드코딩 자체가 취약점은 아니다.

```python
# Bad
DB_PASSWORD = "Prod-Passw0rd!"

# Good
DB_PASSWORD = secret_manager.get("prod/database/password")
```

### 7. 충분하지 않은 키 길이 사용 (PDF 360-363)

**진단:** RSA/DSA/DH/EC/대칭키 생성 파라미터를 찾아 조직·표준의 최소 강도를 충족하는지 본다. 예: RSA 2048비트 이상, AES 128비트 이상을 현재 기준으로 검토한다.

**증거:** 작은 키 공간 때문에 현실적인 계산으로 키 복구 또는 서명 위조 가능.

**오탐 주의:** 바이트 수와 비트 수를 혼동하지 않는다. 알고리즘별 보안 강도는 동일 숫자로 비교할 수 없다.

```python
# Bad
key = rsa.generate_private_key(public_exponent=65537, key_size=1024)

# Good
key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
```

### 8. 적절하지 않은 난수 값 사용 (PDF 364-369)

**진단:** 세션 ID, 재설정 토큰, nonce, 키 생성에 `random`, 시간, PID, 순번을 쓰는지 찾는다. 보안 목적에는 `secrets` 또는 OS CSPRNG를 사용한다.

**증거:** 출력 예측으로 토큰 추측, 세션 탈취, 암호키 복구 가능.

**오탐 주의:** 게임·샘플링·UI 효과 등 보안과 무관한 난수는 대상이 아니다. 암호 nonce는 무작위성뿐 아니라 알고리즘별 유일성 요구를 확인한다.

```python
# Bad
reset_token = str(random.randint(100000, 999999))

# Good
reset_token = secrets.token_urlsafe(32)
```

### 9. 취약한 비밀번호 허용 (PDF 370-374)

**진단:** 최소 길이, 흔한/유출 비밀번호 차단, 사용자 맥락 포함 여부, 변경·재설정 정책을 확인한다. 과도한 조합 규칙보다 충분한 길이와 차단목록을 우선한다.

**증거:** 짧거나 사전 공격에 취약한 비밀번호가 등록됨.

**오탐 주의:** 클라이언트 검증만 있으면 우회 가능하므로 서버 검증을 확인한다. SSO 전용 서비스라 로컬 비밀번호를 받지 않는 경우 적용 범위가 다르다.

```python
# Bad
if len(password) >= 6: create_user(password)

# Good
if len(password) < 12 or password.lower() in breached_password_blocklist:
    raise WeakPassword()
create_user(hash_password(password))
```

### 10. 부적절한 전자서명 확인 (PDF 375-378)

**진단:** 서명된 데이터/JWT/업데이트 파일에서 서명 검증 결과, 알고리즘, 신뢰 키, 대상 데이터와의 결합을 확인한다. 검증 실패 시 반드시 fail closed 한다.

**증거:** 검증을 생략하거나 예외를 무시하고 데이터를 신뢰함, 공격자가 알고리즘/키를 선택 가능.

**오탐 주의:** 단순 해시는 전자서명이 아니다. JWT는 `alg=none`, 알고리즘 혼동, audience/issuer/expiry 검증도 함께 본다.

```python
# Bad
claims = jwt.decode(token, options={"verify_signature": False})

# Good
claims = jwt.decode(token, public_key, algorithms=["RS256"],
                    audience="payments", issuer="https://issuer.example")
```

### 11. 부적절한 인증서 유효성 검증 (PDF 379-381)

**진단:** TLS 인증서 검증 비활성화, 모든 호스트 허용, 커스텀 trust-all callback을 찾는다. 호스트명·체인·유효기간 검증을 유지한다.

**증거:** 중간자 인증서도 수락하여 중요정보 탈취/변조 가능.

**오탐 주의:** 사설 CA 사용 자체는 취약하지 않다. 신뢰 저장소에 필요한 CA만 명시하고 검증은 유지해야 한다.

```python
# Bad
requests.get(url, verify=False)

# Good
requests.get(url, verify="/etc/ssl/certs/org-ca.pem", timeout=5)
```

### 12. 사용자 하드디스크에 저장되는 쿠키를 통한 정보 노출 (PDF 382-385)

**진단:** 쿠키에 비밀번호, 개인정보, 내부 권한값을 평문 저장하는지 확인한다. 쿠키에는 불투명한 세션 식별자만 두고 `Secure`, `HttpOnly`, 적절한 `SameSite`, 만료·범위를 설정한다.

**증거:** 로컬 쿠키 파일·XSS·전송 구간을 통해 중요정보가 노출되거나 변조됨.

**오탐 주의:** 서명된 쿠키는 변조 방지일 뿐 기밀성을 제공하지 않는다. 암호화 토큰도 브라우저 노출과 재사용 위험을 별도 평가한다.

```python
# Bad
resp.set_cookie("profile", json.dumps({"ssn": ssn, "role": role}))

# Good
resp.set_cookie("sid", rotate_session_id(), secure=True, httponly=True,
                samesite="Lax", max_age=1800, path="/")
```

### 13. 주석문 안에 포함된 시스템 주요정보 (PDF 386-389)

**진단:** 주석, docstring, TODO, 샘플 curl, notebook 출력에 계정·비밀번호·내부 IP·키·운영 경로가 남아있는지 검색한다. 발견 시 제거와 함께 노출된 비밀을 폐기·교체한다.

**증거:** 소스 또는 배포 산출물을 통해 공격에 유용한 실제 중요정보가 공개됨.

**오탐 주의:** `password`라는 단어만 있는 설명은 비밀 유출이 아니다. 값의 실재성·민감성과 배포 노출 여부를 확인한다.

```python
# Bad
# prod admin: root / S3cret!, db=10.0.0.12

# Good
# 운영 접속정보는 비밀관리 시스템의 runbook 항목을 참조한다.
```

### 14. 솔트 없이 일방향 해시 함수 사용 (PDF 390-393)

**진단:** 비밀번호 저장에 단순 SHA/MD5 또는 고정 salt를 쓰는지 확인한다. Argon2id, scrypt, bcrypt, PBKDF2 같은 password hashing KDF와 사용자별 무작위 salt를 사용한다.

**증거:** 동일 비밀번호가 동일 해시가 되고 레인보우 테이블·고속 대입 공격에 취약함.

**오탐 주의:** 무결성 체크섬과 비밀번호 저장을 구분한다. 현대 password hash 라이브러리는 결과 문자열에 salt와 파라미터를 포함하므로 별도 salt 컬럼이 없어도 될 수 있다.

```python
# Bad
stored = hashlib.sha256(password.encode()).hexdigest()

# Good
stored = PasswordHasher().hash(password)  # Argon2id, 무작위 salt 포함
```

### 15. 무결성 검사 없는 코드 다운로드 (PDF 394-399)

**진단:** 네트워크에서 받은 플러그인, 업데이트, 스크립트, 모델을 실행/로드하기 전에 신뢰된 서명 또는 고정된 해시를 검증하는지 확인한다. HTTPS만으로 배포자 무결성을 대체하지 않는다.

**증거:** 공격자가 다운로드 경로나 저장소를 변조하면 임의 코드가 실행됨.

**오탐 주의:** 패키지 관리자의 잠금파일·서명 검증이 상위 계층에서 보장될 수 있다. 단, 해시가 다운로드 위치와 함께 공격자에게서 오면 의미가 없다.

```python
# Bad
code = requests.get(plugin_url, timeout=10).content
exec(code, {})

# Good
blob = requests.get(FIXED_URL, timeout=10).content
if not hmac.compare_digest(hashlib.sha256(blob).hexdigest(), PINNED_SHA256):
    raise IntegrityError()
load_verified_package(blob)  # 가능한 한 서명된 패키지 포맷 사용
```

### 16. 반복된 인증시도 제한 기능 부재 (PDF 400, 내용 일부)

**진단:** 로그인·OTP·복구코드 등 인증 시도에 계정과 IP/디바이스 단위의 속도 제한, 지연, 탐지·경보가 있는지 확인한다. 원문 상세 진단과 예시는 401쪽 이후이므로 이 범위에서는 확정적으로 보강하지 않는다.

**증거:** 제한 없이 자동화된 반복 인증이 가능하여 무차별·사전 대입 공격이 가능함.

**오탐 주의:** 단순 프로세스 메모리 카운터는 다중 인스턴스/재시작에서 우회될 수 있다. 영구 계정 잠금은 서비스 거부 공격을 유발하므로 단계적 지연과 복구 절차를 함께 설계한다.

```python
# Bad
if verify_password(user, password): login(user)

# Good (개념 예시; 공유 저장소 기반 제한기 필요)
rate_limiter.check(key=f"login:{account_id}:{client_ip}", limit=5, window=300)
if not verify_password(user, password):
    rate_limiter.record_failure(account_id, client_ip)
    raise InvalidCredentials()
```

## 스킬 통합 시 권장 판정 형식

각 finding은 다음 근거를 모두 남긴다.

1. **Source:** 공격자가 통제하는 입력의 출처와 코드 위치
2. **Propagation:** 변환·검증·정규화 과정
3. **Sink:** 파일, 명령, 네트워크, HTML, 인증/인가 결정 등 위험 동작
4. **Missing control:** 부재하거나 잘못 구현된 통제
5. **Exploit scenario:** 현실적인 공격 입력과 영향
6. **False-positive check:** 프레임워크 기본 보호, 중앙 미들웨어, 배포 권한, 라이브러리 버전 등 확인 결과
7. **Fix:** 문맥에 맞는 안전 API와 서버 측 정책
8. **Reference:** 이 문서의 해당 PDF 페이지 범위

