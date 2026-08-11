# 소프트웨어 보안약점 진단가이드 2021 - Part 3 분석

분석 범위: **PDF 물리 페이지 401-612**. 페이지 표기는 PDF 뷰어 기준이다. 원문의 구현 예시는 Java/C#/C 중심이므로, 항목명과 판정 논리는 보존하되 코드 예시는 Python 웹/서비스 코드에 맞게 새로 작성했다.

## 1. 이 범위의 구성

| PDF 페이지 | 원문 구분 | 항목 |
|---|---|---|
| 401-405 | 제2절 보안기능(앞 항목 계속) | 불충분한 인증 시도 제한 |
| 406-414 | 제3절 시간 및 상태 | 경쟁조건: 검사 시점과 사용 시점(TOCTOU) |
| 415-418 | 제3절 시간 및 상태 | 종료되지 않는 반복문 또는 재귀 함수 |
| 419-424 | 제4절 에러처리 | 오류 메시지 정보노출 |
| 425-428 | 제4절 에러처리 | 오류상황 대응 부재 |
| 429-432 | 제4절 에러처리 | 부적절한 예외 처리 |
| 433-444 | 제5절 코드오류 | Null Pointer 역참조 |
| 445-453 | 제5절 코드오류 | 부적절한 자원 해제 |
| 454-458 | 제5절 코드오류 | 해제된 자원 사용 |
| 459-461 | 제5절 코드오류 | 초기화되지 않은 변수 사용 |
| 462-468 | 제5절 코드오류 | 신뢰할 수 없는 데이터의 역직렬화 |
| 469-475 | 제6절 캡슐화 | 잘못된 세션에 의한 데이터 정보 노출 |
| 476-480 | 제6절 캡슐화 | 제거되지 않고 남은 디버그 코드 |
| 481-486 | 제6절 캡슐화 | Public 메소드부터 반환된 Private 배열 |
| 487-491 | 제6절 캡슐화 | Private 배열에 Public 데이터 할당 |
| 492-496 | 제7절 API 오용 | DNS lookup에 의존한 보안결정 |
| 497-502 | 제7절 API 오용 | 취약한 API 사용 |
| 505-606 | 제5장 부록, 제2절 | 구현단계 보안약점 제거 기준과 안전한 설계 산출물 예시 |
| 607-610 | 용어 정리 | 암호·해시·시큐어코딩·보안약점 진단 관련 용어 |

## 2. 공통 진단 및 증적 원칙

1. **후보 지점 식별**: 위험 API 이름만 찾지 말고 외부 입력, 공유 상태, 자원 획득, 예외 경계, 직렬화 경계를 먼저 표시한다.
2. **데이터/제어 흐름 추적**: 입력(source)에서 위험 동작(sink)까지 값이 어떻게 변하는지, 모든 분기와 예외 경로가 보호되는지 확인한다.
3. **실행 맥락 확인**: 멀티프로세스/멀티스레드/async worker, 프레임워크 기본 보호, 배포 설정, 프록시 동작까지 포함한다.
4. **판정 증적**: 파일과 줄, 입력 원천, 위험 동작, 누락된 통제, 도달 가능한 호출 경로, 공격 또는 장애 결과를 함께 기록한다.
5. **완화 증적**: 단순히 `if`, `try`, `lock`이 존재한다는 사실이 아니라 보호 범위와 실패 시 동작이 충분한지 확인한다.
6. **오탐 배제**: 도달 불가 코드, 테스트 전용 코드, 불변 객체, 프레임워크가 강제하는 보호, 이미 원자적으로 수행되는 연산을 구분한다.
7. **검증**: 정상/경계/악성 입력, 동시성, 실패 분기를 시험하고 요구사항-코드-테스트 간 추적성을 남긴다. 부록은 분석-설계-구현-시험 산출물을 요구사항 ID로 연결하는 요구사항 추적표를 반복적으로 제시한다(PDF 506-606).

### 권장 finding 증적 형식

```text
항목명 / 심각도 / CWE(해당 시)
위치: path:line, 함수 또는 엔드포인트
외부 입력 또는 상태: source
위험 동작: sink
누락 통제와 도달 경로: source -> transform -> sink
영향 및 재현 조건
현재 완화와 그 한계
권장 수정
검증 테스트
PDF 근거 페이지
```

## 3. 구현단계 세부 항목

### 3.1 불충분한 인증 시도 제한 (PDF 401-405)

**진단 절차**

- 인증 함수와 로그인/API 키/OTP/비밀번호 재설정 검증 엔드포인트를 찾는다.
- 실패 횟수를 사용자, 계정, IP/기기 등 적절한 키로 기록하고 일정 횟수 후 지연, 잠금, 추가 인증 또는 차단하는지 확인한다.
- 성공 시 카운터 초기화, 시간창/잠금 해제 정책, 분산 인스턴스 간 공유 저장소, 원자적 증가 여부를 확인한다.
- 원문은 인증 시도 횟수 검사 루틴이 없으면 취약, 제한 카운터가 있으면 안전하다고 판정한다(PDF 404-405).

**필수 증적**: 인증 엔드포인트, 실패 카운터 저장 위치와 키, 임계값, 시간창, 원자성, 차단 응답, 성공/실패/동시 요청 테스트.

**오탐 주의**: API gateway/IdP/WAF가 실제로 제한을 강제하는 경우 애플리케이션 코드에 로직이 없다는 이유만으로 취약 판정하지 않는다. IP만 제한하면 NAT 사용자 DoS와 분산 공격 우회가 가능하다.

```python
# Bad: 무제한 검증
def login(username, password):
    return issue_token(username) if verify(username, password) else None

# Good: 공유 저장소의 원자적 카운터 + 시간창
MAX_ATTEMPTS = 5
WINDOW_SECONDS = 900

def login(username, password, client_ip, limiter):
    key = f"login:{username}:{client_ip}"
    if limiter.is_blocked(key, MAX_ATTEMPTS, WINDOW_SECONDS):
        raise TooManyRequests("잠시 후 다시 시도하세요")
    if not verify(username, password):
        limiter.increment_atomic(key, ttl=WINDOW_SECONDS)
        raise InvalidCredentials("인증에 실패했습니다")
    limiter.clear(key)
    return issue_token(username)
```

### 3.2 경쟁조건: 검사 시점과 사용 시점(TOCTOU) (PDF 406-414)

**진단 절차**

- 파일, 심볼릭 링크, 임시 파일, DB 행, 캐시, 잔액/재고 등 공유 자원의 `검사 -> 사용/변경` 쌍을 찾는다.
- 검사와 사용 사이에 다른 실행 주체가 상태를 바꿀 수 있는지 확인한다.
- 락이 두 동작 전체를 감싸는지, DB 트랜잭션/조건부 갱신/고유 제약/원자 API가 적용되는지 확인한다.
- 원문은 하나의 공유 자원에 동시 접근 가능하면 취약하고 동기화 구문 또는 안전한 pool 관리가 있으면 안전하다고 한다(PDF 411). 실제 경쟁이 불가능한 실행 맥락이면 취약하지 않다(PDF 413).

**필수 증적**: 공유 자원, 경쟁 실행자, 검사와 사용 위치, 스케줄 교차 시나리오, 락/트랜잭션 범위, 동시성 테스트.

**오탐 주의**: 프로세스 로컬 `threading.Lock`은 다중 프로세스/다중 호스트를 보호하지 않는다. 반대로 단일 실행자에서만 접근하거나 DB가 조건부 갱신을 원자 보장하면 오탐이다.

```python
# Bad: exists() 이후 대상이 바뀔 수 있음
if upload_path.exists():
    upload_path.unlink()

# Good: 디렉터리 FD를 기준으로 심볼릭 링크를 따르지 않고 원자적으로 열기
import os
fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
             0o600, dir_fd=safe_dir_fd)
with os.fdopen(fd, "wb") as out:
    out.write(data)
```

### 3.3 종료되지 않는 반복문 또는 재귀 함수 (PDF 415-418)

- 외부 입력이 반복 횟수, 재귀 깊이, 종료 토큰을 결정하는 루프/재귀를 찾는다.
- 모든 경로에 기저 조건이 있고 입력 크기 감소가 보장되는지, 상한/timeout/cancellation이 있는지 확인한다.
- 원문은 제어문으로 재귀를 빠져나올 수 있으면 안전하다고 한다(PDF 416-418). 동일 이름의 함수라도 오버로드 호출이거나 실제 순환이 없으면 취약하지 않다는 취지의 예외를 든다(PDF 417).

```python
# Bad
def walk(node):
    return [node] + walk(node.parent)

# Good: 순환 및 깊이 제한
def walk(node, *, max_depth=100):
    result, seen = [], set()
    for _ in range(max_depth):
        if node is None or id(node) in seen:
            return result
        seen.add(id(node)); result.append(node); node = node.parent
    raise ValueError("구조가 너무 깊습니다")
```

**증적/시험**: 종료 조건, 단조 감소 값, 최대 반복/깊이, 순환 입력과 최대 크기 입력의 시간·메모리 측정. 단지 재귀라는 이유만으로 판정하지 않는다.

### 3.4 오류 메시지 정보노출 (PDF 419-424)

- 사용자 응답, 로그, 상태 페이지에서 스택 트레이스, 경로, SQL, 구성, 토큰, 개인정보가 노출되는지 확인한다.
- 원문은 시스템 환경·사용자·관련 데이터 등 내부 정보가 외부 오류 메시지에 포함되면 취약하다고 한다(PDF 421-423).

```python
# Bad
except Exception as exc:
    return {"error": repr(exc), "trace": traceback.format_exc()}, 500

# Good
except Exception:
    incident_id = secrets.token_hex(8)
    logger.exception("request failed", extra={"incident_id": incident_id})
    return {"error": "요청을 처리하지 못했습니다", "incident_id": incident_id}, 500
```

**증적**: 실제 HTTP 응답, debug 설정, 오류 핸들러, 로그 접근권한과 마스킹. 내부 제한 로그에 상세 오류가 있다는 사실만으로 외부 정보노출로 판정하지 않는다.

### 3.5 오류상황 대응 부재 (PDF 425-428)

- 빈 `except`, `pass`, 실패 반환값 무시, 오류 후 정상 처리 계속, 트랜잭션 rollback 누락을 찾는다.
- 원문은 오류를 잡고 아무 조치도 하지 않아 실행이 계속되는 경우를 취약 사례로 든다(PDF 425-427).

```python
# Bad
try:
    charge(order)
except PaymentError:
    pass
mark_paid(order)

# Good
try:
    charge(order)
except PaymentError as exc:
    logger.warning("payment rejected", extra={"order_id": order.id})
    order.mark_failed()
    raise PaymentRejected() from exc
else:
    order.mark_paid()
```

**오탐**: 의도적 best-effort 정리에서 예외를 무시하더라도 상태 일관성과 관측 가능성이 유지되면 취약이 아닐 수 있다. 주석·테스트·호출자 계약을 확인한다.

### 3.6 부적절한 예외 처리 (PDF 429-432)

- 광범위한 `except Exception`/bare `except`, 잘못된 fallback, 반환값 미검사, 보안 실패를 성공으로 바꾸는 코드를 찾는다.
- 원문은 반환값이 의도한 값인지 검사하고 광범위한 예외 대신 구체적인 예외를 처리하도록 요구한다(PDF 429-431).

```python
# Bad: 인증 백엔드 장애를 guest 성공으로 변환
try:
    role = directory.lookup(user)
except Exception:
    role = "user"

# Good: 예상 오류만 처리하고 fail closed
try:
    role = directory.lookup(user)
except DirectoryUnavailable as exc:
    raise ServiceUnavailable("인증 서비스를 사용할 수 없습니다") from exc
if role not in ALLOWED_ROLES:
    raise AccessDenied()
```

### 3.7 Null Pointer 역참조 (PDF 433-444)

- `None` 가능 원천(DB 조회, dict.get, regex search, optional API, 실패 반환)에서 속성/인덱스/호출까지 데이터 흐름을 추적한다.
- 원문은 참조 전 널 검사가 있으면 안전, 없으면 취약이라고 하며(PDF 436), 가능한 널 원천과 분기별 데이터 흐름을 상세히 점검한다(PDF 437-444).

```python
# Bad
user = repo.find(user_id)
return user.email.lower()

# Good
user = repo.find(user_id)
if user is None:
    raise NotFound("사용자를 찾을 수 없습니다")
return user.email.lower()
```

**오탐**: 타입 불변식, 선행 guard, 예외를 던지는 조회 API, 프레임워크의 non-null 계약을 고려한다. 단일 함수 인자가 형식상 optional이어도 실제 모든 호출자가 non-null을 보장하면 도달 가능성을 증명해야 한다(PDF 443 취지).

### 3.8 부적절한 자원 해제 (PDF 445-453)

- 파일, 소켓, DB cursor/connection, lock, subprocess, 임시 파일을 획득한 모든 경로에서 해제하는지 확인한다.
- 원문은 예외를 포함한 모든 분기에서 해제되면 안전, 해제되지 않는 분기가 있으면 취약하다고 한다(PDF 450). 자원을 반환하는 함수라면 해제 책임이 호출자에게 이전되므로 계약과 호출자를 확인한다(PDF 453).

```python
# Bad
f = open(path, "rb")
data = parse(f)  # 예외 시 close 누락
f.close()

# Good
with open(path, "rb") as f:
    data = parse(f)
```

**증적**: 획득/해제 지점, ownership 계약, 예외 분기, pool 고갈 테스트. GC가 언젠가 정리한다는 사실은 결정적 해제 증적이 아니다.

### 3.9 해제된 자원 사용 (PDF 454-458)

- `close()`, context manager 종료, pool 반환 뒤 객체를 사용하거나 callback/task에 전달하는지 추적한다.
- 원문은 해제 뒤 사용으로 도달하면 취약, 해제 후 모든 제어 흐름이 사용 지점에 도달하지 않으면 안전하다고 한다(PDF 456).

```python
# Bad
with db.cursor() as cursor:
    rows = cursor.execute(query)
return rows.fetchall()  # cursor 종료 후 접근

# Good
with db.cursor() as cursor:
    cursor.execute(query)
    rows = cursor.fetchall()
return rows
```

Python은 메모리 use-after-free가 흔치 않지만 닫힌 파일/소켓/cursor, 반환된 pool 객체, mmap/view 수명에서 같은 진단 논리를 적용한다.

### 3.10 초기화되지 않은 변수 사용 (PDF 459-461)

- 조건/예외/match 분기 일부에서만 할당하고 뒤에서 사용하는 지역 변수와 상태 필드를 찾는다.
- 원문은 변수 사용 전에 올바른 초기값이 할당되지 않으면 기본적으로 취약하다고 한다(PDF 460).

```python
# Bad
if mode == "x":
    target = primary
elif mode == "y":
    target = backup
connect(target)

# Good
targets = {"x": primary, "y": backup}
try:
    target = targets[mode]
except KeyError as exc:
    raise ValueError("지원하지 않는 모드") from exc
connect(target)
```

Python에서는 대개 `UnboundLocalError`로 서비스 거부가 되며, 이전 스택 값 노출이라는 C의 영향은 그대로 적용하지 않는다.

### 3.11 신뢰할 수 없는 데이터의 역직렬화 (PDF 462-468)

- 네트워크, 업로드, 메시지 큐, 캐시/DB의 공격자 영향 데이터가 `pickle`, `dill`, `marshal`, PyYAML unsafe loader, 객체 훅으로 들어가는지 찾는다.
- 원문은 신뢰할 수 없는 직렬화 스트림을 역직렬화하면 취약하고, 허용 목록 또는 HMAC 등으로 데이터 무결성을 검증하면 안전하다고 한다(PDF 466-468). 단, 서명은 키 관리·재전송 방지·신뢰 경계가 명확해야 한다.

```python
# Bad: 임의 코드 실행 가능
obj = pickle.loads(request.body)

# Good: 데이터 전용 포맷 + 엄격한 스키마
payload = json.loads(request.body)
obj = JobRequest.model_validate(payload)  # extra='forbid', 크기 제한 별도 적용
```

**증적**: 입력 신뢰 경계, 역직렬화 API, 허용 타입, 서명 생성 주체/키 저장, 크기·깊이 제한. 오직 서버가 생성하고 공격자가 읽기/쓰기 불가능한 blob이면 위험도가 달라진다.

### 3.12 잘못된 세션에 의한 데이터 정보 노출 (PDF 469-475)

- 전역/클래스/싱글톤 변수에 요청·사용자별 데이터를 저장하는지, async context 전파가 섞이는지 확인한다.
- 원문은 서블릿의 non-final 멤버 필드에 사용자 상태를 저장하면 취약하며 지역 변수 또는 세션별 저장을 사용하도록 한다(PDF 473-475).

```python
# Bad: 모든 요청이 공유
current_report = None
def report(request):
    global current_report
    current_report = build_report(request.user)
    return current_report

# Good: 요청 지역 상태
def report(request):
    result = build_report(request.user)
    return result
```

**증적**: 상태의 scope/lifetime, worker 모델, 동시 사용자 교차 테스트. 불변 상수·읽기 전용 공유 캐시는 사용자 정보가 아니므로 오탐이다.

### 3.13 제거되지 않고 남은 디버그 코드 (PDF 476-480)

- `DEBUG=True`, debugger endpoint, test admin route, `breakpoint()`, 민감 출력, 우회 계정/토큰, 개발용 CORS와 mock 인증을 찾는다.
- 원문은 배포 전 디버그 코드를 확인·삭제하도록 하며, 단순 출력뿐 아니라 시스템 제어·인증 우회 가능성을 본다(PDF 476-479).

```python
# Bad
@app.get("/__debug/login")
def debug_login():
    return issue_admin_token("developer")

# Good: 배포 산출물에 경로 자체를 포함하지 않음
# 진단 정보는 인증·권한·감사를 갖춘 별도 운영 도구에서 제공한다.
```

**오탐**: 로컬 테스트 디렉터리가 배포 산출물에서 제외됨을 CI/package manifest로 입증하면 production 취약점이 아니다.

### 3.14 Public 메소드부터 반환된 Private 배열 (PDF 481-486)

원문 명칭의 `부터`는 그대로 보존한다. Python에서는 내부 mutable 컬렉션의 참조를 외부에 그대로 반환하는 문제로 해석한다.

```python
# Bad
class ACL:
    def __init__(self): self._roles = ["reader"]
    def roles(self): return self._roles

# Good: 불변 snapshot
class ACL:
    def __init__(self): self._roles = ["reader"]
    def roles(self): return tuple(self._roles)
```

- private 배열이 public 메서드에서 반환되는지 확인하고, 일반 객체 원소는 얕은 복사만으로 내부 객체가 공유되는지도 확인한다(PDF 484-485).
- 불변 tuple/frozenset 또는 불변 원소만의 복사본은 안전하다. 반환이 의도된 공개 mutable API이고 권한 경계가 아니라면 보안 영향부터 입증한다.

### 3.15 Private 배열에 Public 데이터 할당 (PDF 487-491)

```python
# Bad: 호출자가 원본 list를 바꾸면 내부 ACL도 변경됨
class ACL:
    def set_roles(self, roles): self._roles = roles

# Good: 입력 snapshot과 불변화
class ACL:
    def set_roles(self, roles):
        self._roles = tuple(str(role) for role in roles)
```

- public 인자의 mutable 객체가 내부 필드에 직접 할당되는지 확인한다(PDF 490).
- 중첩 mutable 객체는 `list(x)` 같은 얕은 복사로 충분하지 않을 수 있다. DTO 불변화, 검증 후 재구성, 필요한 범위의 deep copy를 사용한다.

### 3.16 DNS lookup에 의존한 보안결정 (PDF 492-496)

- hostname/reverse DNS 결과만으로 권한, 내부망, webhook/SSRF 목적지, TLS 신뢰를 결정하는지 찾는다.
- 원문은 DNS 변조 가능성 때문에 도메인 이름 기반 보안결정을 피하고 IP 직접 비교 등 추가 검증을 요구한다(PDF 492-495). 현대 환경에서는 IP 비교만으로도 재바인딩·IPv6·redirect 우회가 남으므로 연결 시점의 실제 peer와 허용 CIDR, HTTPS 인증서를 함께 검증한다.

```python
# Bad
if socket.gethostbyaddr(client_ip)[0].endswith(".trusted.example"):
    allow_admin()

# Good: 인증된 주체의 명시적 권한으로 결정
principal = verify_mtls_peer(request.transport.peer_certificate)
if "admin" not in principal.roles:
    raise AccessDenied()
```

**오탐**: DNS가 표시/로깅에만 사용되고 보안결정에 영향을 주지 않으면 취약하지 않다.

### 3.17 취약한 API 사용 (PDF 497-502)

- 조직/언어별 금지 API 목록을 만들고 사용처를 찾은 뒤 입력·출력 검증과 대체 API 존재 여부를 확인한다(PDF 501).
- Python 우선 후보: `eval`, `exec`, `compile`(외부 입력), `pickle.loads`, `yaml.load` unsafe loader, `subprocess(..., shell=True)`, `os.system`, `tempfile.mktemp`, `hashlib.md5/sha1`의 보안 용도, `random`의 토큰 용도, `tarfile.extractall`/`zipfile`의 경로 검증 없는 추출, `requests(..., verify=False)`.

```python
# Bad
result = eval(request.args["expression"])

# Good: 허용 문법만 해석
tree = ast.parse(request.args["expression"], mode="eval")
validate_allowed_arithmetic_nodes(tree)
result = evaluate_arithmetic(tree)
```

**판정 원칙**: API 이름만으로 확정하지 않는다. 보안 관련 용도가 아닌 MD5 체크섬, 상수만 실행하는 subprocess, 안전한 wrapper 내부 사용은 맥락에 따라 오탐이다. 대체 API가 없으면 인자·반환값·경계 검증이 충분한지 증명해야 한다(PDF 501).

## 4. 부록에서 추출한 보고·커버리지 체계 (PDF 505-606)

부록은 코딩 항목 목록만 제시하지 않고, 각 보안요구사항에 대해 다음 산출물 연결을 반복한다.

```text
사용자 요구사항 정의서
  -> 요구사항 추적표
  -> 아키텍처 설계서(요구사항 + 구현방안)
  -> 개발가이드
  -> 단위/통합 테스트 케이스
  -> 유즈케이스·클래스·화면·ERD·테이블 정의서(해당 시)
```

### 4.1 스킬에 넣을 커버리지 매트릭스

| 필드 | 기록 내용 |
|---|---|
| Requirement ID | 예: SR-010601. 프로젝트 자체 ID가 있으면 우선 사용 |
| 보안요구사항 | 항목명과 보호 대상 |
| 입력/자산/신뢰 경계 | 공격자 통제 입력, 중요 데이터, 실행 환경 |
| 설계 통제 | allowlist, 인코딩, 인증/인가, 암호화, 원자성 등 |
| 구현 위치 | 파일:줄, 함수/클래스/endpoint |
| 자동 진단 | 규칙 ID와 결과, 미지원 이유 |
| 수동 진단 | 검토 경로와 판단 근거 |
| 단위 시험 | 정상/경계/악성 입력과 기대 결과 |
| 통합 시험 | 프록시·DB·세션·분산 환경을 포함한 결과 |
| 상태 | 적용/부분 적용/미적용/해당 없음 |
| 잔여 위험 | 예외 승인, 소유자, 만료일 |

### 4.2 부록의 보안요구사항 커버리지

| 요구사항군 | 핵심 검수 기준 | PDF 페이지 |
|---|---|---|
| DBMS 조회 및 결과 검증 | SQL 삽입 방어, parameter binding, 결과 검증 | 506, 513-518 |
| XML 조회 및 결과 검증 | XPath/XML 삽입 방어, 입력 제한 | 506, 519-521 |
| 디렉토리 서비스 조회 및 결과 검증 | LDAP DN/filter escaping과 허용 입력 | 506, 521-523 |
| 시스템 자원 접근 및 명령어 수행 입력값 검증 | 경로 정규화·기준 디렉터리, 명령 allowlist | 506, 523-526 |
| 웹 서비스 요청 및 결과 검증 | 반사/저장 XSS, context별 출력 인코딩 | 506-507, 527-530 |
| 웹 기반 중요 기능 수행 요청 유효성 검증 | 세션별 CSRF 토큰, 중요 기능 재인증 | 507, 530-534 |
| HTTP 프로토콜 유효성 검증 | CR/LF 제거, redirect 목적지 allowlist | 507, 535-537 |
| 허용된 범위 내 메모리 접근 | 버퍼 경계, 위험 함수 대체 | 507, 538-540 |
| 보안기능 입력값 검증 | 세션·쿠키·인증/권한 입력의 서버 검증 | 507-508, 541-546 |
| 업로드·다운로드 파일 검증 | 확장자/Content-Type뿐 아니라 signature, 저장·다운로드 경로 통제 | 508, 546-551 |
| 인증 대상 및 방식 | 중요 기능 인증, 안전한 인증, 2단계 인증 | 508-509, 552-561 |
| 인증 수행 제한 | 실패 횟수·시간 제한과 시험 | 509, 562-568 |
| 비밀번호 관리 | 생성·전송·salted hash 저장·재설정·이력 | 509, 569-576 |
| 중요자원 접근통제 | 서버측 권한 검증, 관리자 페이지 통제 | 509-510, 577-584 |
| 암호키 관리 | 키 생명주기, 복구, 유효기간, 설정파일과 키 분리 | 510, 585-587 |
| 암호연산 | 검증된 알고리즘·키 길이·salt·CSPRNG | 510, 588-590 |
| 중요정보 저장 | 암호화, 키/salt 분리, 안전 삭제, 쿠키 최소화 | 510, 591-593 |
| 중요정보 전송 | HTTPS/안전 채널, 중요 쿠키 보호 | 510-511, 594-596 |
| 예외처리 | 명시적·런타임 예외 처리, 오류 정보노출 방지 | 511, 597-600 |
| 세션통제 | 세션 격리, 만료/로그아웃, 128-bit 이상 안전한 세션 ID | 511, 601-606 |

### 4.3 부록 기반 시험 증적 체크리스트

- 요구사항 ID와 관련 컴포넌트/프로그램 ID가 연결되어 있는가.
- 작업 권한, 시험 데이터, 처리 절차, 기대 결과, 실제 결과가 기록되어 있는가.
- 정상 요청뿐 아니라 토큰 누락/불일치, 권한 부족, 변조 입력, 반복 실패, 만료·로그아웃을 시험했는가.
- 단위 시험은 통제 함수의 경계값을, 통합 시험은 실제 프록시/세션/DB/분산 저장소를 포함하는가.
- `해당 없음`은 탐색 범위와 근거가 기록되어 있는가.

## 5. 대표적인 부록 요구사항의 Python Bad/Good 예시

### 5.1 SQL 삽입 (PDF 513-518)

```python
# Bad
cursor.execute(f"SELECT * FROM users WHERE name = '{name}'")

# Good
cursor.execute("SELECT * FROM users WHERE name = %s", (name,))
```

### 5.2 경로조작과 파일 업로드 (PDF 523-526, 546-551)

```python
# Bad
target = UPLOAD_DIR / upload.filename
upload.save(target)

# Good: 서버 생성 이름, 크기 제한, magic signature 검증, 비실행 영역 저장
safe_name = f"{uuid.uuid4().hex}.bin"
target = UPLOAD_DIR / safe_name
data = upload.read(MAX_BYTES + 1)
if len(data) > MAX_BYTES or detect_type(data) not in ALLOWED_TYPES:
    raise ValueError("허용되지 않은 파일")
target.write_bytes(data)
```

확장자와 Content-Type은 위변조가 쉬우므로 파일 signature로 종류를 검증하는 것이 안전하다는 원문 주의를 보존한다(PDF 550).

### 5.3 XSS (PDF 527-530)

```python
# Bad (Flask/Jinja)
return Markup(request.args["message"])

# Good: 템플릿의 context-aware autoescape 유지
return render_template("message.html", message=request.args["message"])
```

### 5.4 CSRF (PDF 530-534)

```python
# Bad: 쿠키 인증 상태 변경 요청에 CSRF 확인 없음
@app.post("/email")
def change_email(): ...

# Good: 프레임워크 CSRF middleware를 전역 적용하고 예외 endpoint를 최소화
app.add_middleware(CSRFProtection, secret=csrf_secret)
```

원문 절차는 세션별 토큰 생성·저장, 폼 전달, 요청 토큰과 세션 토큰 비교, 불일치 오류 처리이며 중요 기능에는 재인증도 요구한다(PDF 532-533).

### 5.5 HTTP 응답분할과 오픈 리다이렉트 (PDF 535-537)

```python
# Bad
response.headers["X-Name"] = request.args["name"]
return redirect(request.args["next"])

# Good
name = request.args["name"]
if "\r" in name or "\n" in name:
    raise ValueError("invalid header")
next_id = request.args.get("next", "home")
return redirect(ALLOWED_DESTINATIONS.get(next_id, "/"))
```

### 5.6 비밀번호 저장 (PDF 569-574)

```python
# Bad
digest = hashlib.sha256(password.encode()).hexdigest()

# Good: 검증된 password hashing KDF가 salt·cost를 관리
digest = password_hasher.hash(password)  # Argon2id/bcrypt/scrypt 정책
password_hasher.verify(digest, candidate)
```

원문의 SHA2+salt 일반 지침(PDF 573)은 2021 기준 표현이다. 비밀번호에는 빠른 범용 해시보다 현대적인 password hashing KDF와 비용 매개변수를 우선한다.

### 5.7 중요자원 접근통제 (PDF 577-584)

```python
# Bad: URL의 user_id만 신뢰
return repo.get_document(request.path_params["document_id"])

# Good: 객체 단위 서버측 인가
doc = repo.get_document(document_id)
if not policy.can_read(request.user, doc):
    raise AccessDenied()
return doc
```

### 5.8 암호키·난수·중요정보 (PDF 585-596)

```python
# Bad
KEY = b"hard-coded-key"
reset_token = str(random.randint(0, 999999))

# Good
key = key_manager.get_active_key("customer-data")
reset_token = secrets.token_urlsafe(32)
ciphertext = aead_encrypt(key, plaintext, associated_data=record_id)
```

키는 코드/암호문과 분리하고 회전·폐기·복구·유효기간을 기록한다. `verify=False`, 평문 중요정보 전송, 중요정보 쿠키 장기 저장을 별도 점검한다.

### 5.9 세션 통제 (PDF 601-606)

```python
# Bad
response.set_cookie("session", session_id)

# Good
response.set_cookie(
    "session", rotate_session_id_after_login(session_id),
    secure=True, httponly=True, samesite="Lax", max_age=1800,
)
```

로그인 후 ID 회전, 로그아웃 시 서버측 폐기, idle/absolute timeout, 세션 간 데이터 격리를 함께 확인한다. 원문은 서버에서 안전하게 생성한 최소 128비트 세션 ID를 제시한다(PDF 603).

## 6. 진단 보고서 품질 기준

- 각 finding은 **실제 도달 가능한 공격/장애 경로**를 제시한다.
- `취약 API 발견`과 `악용 가능한 취약점 확정`을 구분한다.
- 프레임워크·인프라 완화는 구성 파일, 실행 응답 또는 시험 결과로 입증한다.
- 수정 예시는 기능 계약, 실패 정책, 동시성, 키/비밀 관리까지 포함한다.
- CWE/심각도는 항목명만 보고 자동 부여하지 말고 노출도·권한·영향·전제조건을 반영한다.
- 커버리지 표에는 미검토 파일/언어/생성 코드/외부 서비스와 정적 분석 한계를 명시한다.
- 모든 `해당 없음`과 오탐 종결에는 근거를 남긴다.

## 7. 용어·시대성 주의 (PDF 607-610)

- 부록의 암호 알고리즘·키 길이 예시는 2021년 문서이므로 현재 조직 정책과 최신 표준을 우선 확인한다.
- 원문의 언어별 API/프레임워크 이름을 Python에 기계적으로 대응시키지 말고 보안 속성(원자성, 신뢰 경계, 불변성, 출력 context, fail-closed)을 보존한다.
- “소프트웨어 보안약점”은 공격을 유발할 가능성이 있는 잠재적 결함, “진단도구”는 소스코드에서 이를 찾는 도구, “진단원”은 잔존 약점을 판단하고 조치 및 결과 확인까지 수행하는 역할로 정리된다(PDF 609-610).
