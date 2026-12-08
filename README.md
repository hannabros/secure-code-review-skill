# Secure Code Review

다중 언어 저장소를 보안 가이드의 전 항목에 따라 점검하고, 항목별 검사 결과와 수정안을 localhost 브라우저에서 검토한 뒤 검증 가능한 패치만 선택적으로 반영하는 스킬·플러그인입니다. **Claude Code와 Codex 양쪽에서 동작합니다.**

2021 소프트웨어 보안약점 진단가이드의 언어 비종속 통제는 모든 감지 언어에 공통 적용합니다. 가이드에서 언어·런타임 조건을 명시한 통제는 해당 언어나 FFI·unsafe·네이티브 경계가 확인될 때만 적용합니다. 2022 Python 시큐어코딩 가이드는 `.py`, `.pyi`, `.pyw`에만 적용합니다.

Git 저장소에서는 tracked 파일과 Git이 ignore하지 않은 untracked 파일만 점검합니다. `.gitignore`, `.git/info/exclude`, 전역 exclude 설정에 걸린 파일과 `.git` 메타데이터는 discovery, scanner, 리뷰 앱에서 제외됩니다. 이미 tracked 상태인 파일은 이후 ignore 패턴과 이름이 일치해도 계속 검토 대상입니다.

리뷰 계획은 2021 가이드 49개 항목을 기준으로 생성됩니다. Python이 있으면 Python 가이드 45개 항목을 동일한 보안 속성의 control ID에 병합합니다. 전체 범위의 파일 해시·언어·라인 수를 봉인한 뒤 자동 후보와 49개 수동 통제 체크를 각각 처분합니다. 미검사 항목, 미처분 후보, 미완료 수동 체크, 확인하지 않은 파서 오류가 하나라도 남거나 파일이 변경되면 리뷰 앱이 열리지 않습니다.

Claude Code에서는 `/secure-code-review:secure-code-review`, Codex에서는 `$secure-code-review`로 호출합니다. 파일, 패키지 또는 저장소와 함께 호출하면 다음 내용을 제공합니다.

- 저장소 기준 파일 경로와 정확한 라인 범위
- 주변 문맥과 라인 번호가 포함된 AS-IS / TO-BE split diff
- 심각도, 취약점 분류, 공격 시나리오, 영향 및 수정 이유
- Python 시큐어코딩 가이드와 소프트웨어 보안약점 진단가이드 근거
- 가이드, 언어, 공통/언어별 적용 유형, 항목, 상태, 파일별 필터링
- Findings, Advisories, Needs Review, Coverage 화면과 항목별 검토 증적
- `review_export.py`로 `findings.tsv` + `SECURE-REVIEW.md` 산출
- 봉인된 파일·라인·후보 수와 항목별 scope hash, 후보 수, 수동 체크 수
- 검증된 수정안 선택 및 일괄 반영

삭제된 행은 빨간색, 추가된 행은 초록색으로 표시됩니다. 브라우저에서 최종 확인한 수정안만 working tree에 반영되며 자동으로 stage하거나 commit하지 않습니다.

브라우저에 표시되는 TO-BE는 설명문이 아니라 해당 언어의 실제 교체 코드입니다. 현재 Python은 전체 파일 AST 검증 후 Apply할 수 있습니다. 다른 언어 finding은 분석 결과와 exact diff를 표시하지만 validator가 추가되기 전까지 Apply가 비활성화됩니다. 저장소 밖의 설정이 필요하거나 안전한 exact replacement를 확정할 수 없는 항목은 브라우저의 Needs Review 화면에 표시됩니다.

## 판정 정확도 계층

전수조사와 별개로, 판정의 근거를 기계적으로 강제하는 세 계층이 있습니다.

**Rule Pack** — `skills/secure-code-review/rules/<control-id>.json`이 항목별 판정 계약입니다. 적용 언어·프레임워크, 위험 source, 전파 규칙, 위험 sink, 안전한 guard, 오탐 조건, finding 확정에 필요한 증거, 가이드 근거, 안전·취약 합성 예제를 담습니다. `proof_level`이 게이트의 요구 수준을 정합니다.

- `dataflow`: 분석기가 증명한 source→sink 쌍이 없으면 finding 불가
- `local`: AST·설정 매칭과 sink 실증만 요구 (source 불필요)
- `architectural`: 기본 `needs_review`

`rules/index.json`이 팩별 SHA-256과 팩 세트 해시를 보유하고, manifest의 `rule_packs`에 그대로 실립니다. 테스트가 모든 팩의 `examples.vulnerable`은 탐지되고 `examples.safe`는 탐지 0임을 강제하므로 팩과 분석기가 어긋나면 CI가 깨집니다.

**흐름 분석기** — `skills/secure-code-review/scripts/analyzer/`가 함수별로 격리된 상태를 유지하며 Python을 해석합니다. 변수별 null 격자, `if`/`while`/`for`/`try`/`with` 분기와 `return`·`raise`에 의한 경로 종료, `and`·`or` 단축 평가, `if value` / `is None` / `is not None` / `isinstance` / `assert` / walrus에 의한 상태 정제, 타입 힌트 `Optional[T]`·`T | None` 해석, 같은 파일 함수의 반환값 요약을 다룹니다. AST를 한 번만 순회하며 노드 종류별로 checker를 호출하므로 항목 수가 늘어도 순회 횟수는 늘지 않습니다.

**의미 검증 게이트** — `scripts/finding_gate.py`. 팩이 있는 항목의 finding은 `flow` 객체(`source`, `sink`, `guards`, `unguarded_path`)를 반드시 포함해야 하고, `sink.line`이 finding 범위 안에 있어야 하며, **그 라인에 해당 sink 종류의 AST 노드가 실제로 존재**해야 합니다. `dataflow` 수준에서는 `source.line → sink.line` 쌍이 manifest의 분석기 증거에 있어야 하며, 없으면 finding이 거부되고 후보를 `needs_review`로 처분하라는 지시가 나옵니다. finding마다 `verification_method`(`analyzer` / `ast-local` / `manual`)가 기록됩니다.

**후보 원장** — 후보는 결정적인 두 층에서만 나옵니다. 팩이 있는 항목은 분석기 증거(`python-analyzer`, `python-syntactic`)이고, 팩이 없는 항목은 Python 가이드가 "안전하지 않은 코드 예시"로 싣는 코드 형태를 잡는 형태 탐지(`python-ast-surface`)입니다. 분석기가 이미 판정한 줄에는 형태 탐지 후보를 중복해서 만들지 않습니다.

정규식 probe 히트는 후보가 아니라 `probe_statistics`입니다. 통제별 `probe_hot_files`로 수동 체크가 먼저 읽을 파일을 알려 주는 용도로만 씁니다. 판정 근거가 없는 히트를 수천 건씩 처분하게 하면 실제 검토가 기계적 처분으로 바뀌기 때문입니다.

**자동 처분** — 분석기가 `advisory`로 판정한 후보는 template에 미리 채워집니다(`"auto": true`, 조치 문구는 팩의 `remediation`). 검토자가 직접 판정할 것은 분석기 힌트가 `confirmed`·`needs_review`인 후보와 형태 탐지 후보뿐입니다. 자동 처분은 코드가 다르게 말할 때 덮어쓸 수 있습니다.

현재 팩이 구현된 항목은 `null-pointer-dereference`, `improper-exception-handling`,
`missing-error-response`, `debug-code-left-in-production`, `weak-cryptography`,
`insecure-randomness`, `hardcoded-sensitive-information`, `improper-resource-release`,
`path-traversal-resource-injection` 아홉 개입니다. 나머지 항목 중 코드 형태가 있는 약점은
형태 탐지가 후보로 올리고, 인증·인가 누락처럼 "없는 통제"는 항목별 수동 체크가 맡습니다. 뒤의 다섯 팩은 **용도 판별**이 판정 축입니다. md5·random은
비밀번호·토큰·서명 같은 보안 값에 쓰일 때만 확정이고 식별자·지터 용도는 구문층 개선권고,
하드코드 비밀은 빈 값·플레이스홀더를 오탐으로 걸러내며, 경로 조작은 라우트·툴 진입점의 파라미터나
`request.*` 값이 검증 없이 파일 sink에 닿으면 `needs_review`(호출자를 봐야 확정)이고, 진입점이
그 값을 같은 파일의 헬퍼에 넘겨 헬퍼의 파라미터가 sink에 닿는 1홉 호출도 헬퍼의 sink 줄에 보고합니다.
평범한 헬퍼의 파라미터만으로는 구문층 개선권고에 머뭅니다. 팩의 `syntactic.silence_means`가
`false_positive`이면 해당 라인에 아무 증거도 없다는 것 자체가 "sink 아님"의 근거입니다.

**예외 처리 판정 축** — 예외 처리 계열의 판정은 `except` 절의 넓이가 아니라 **핸들러가
어떻게 종료하는가**로 결정됩니다. 로깅 후 재전파나 `sys.exit`는 fail-closed이므로 보고하지
않습니다. 성공값·빈 컨테이너·기본 인스턴스·대체값을 반환하거나, 보안 관련 값이 그대로
하류로 흐르는 상태에서 예외를 삼키면 fail-open입니다. `return None` / `return False`는
같은 파일의 호출부가 그 값을 실패로 취급하는지 확인한 뒤 판정하며, 호출부를 찾지 못하면
`needs_review`로 남습니다.

**2층 판정** — 팩이 있는 항목의 증거는 두 층으로 나뉩니다. 의미층(`python-analyzer`)은
fail-open 종료, 비밀정보 흐름처럼 취약 경로를 증명하는 증거이고, 구문층(`python-syntactic`)은
"광범위 except가 있다", "logger.debug가 있다"처럼 가이드가 금지하는 모양 자체입니다.
구문층 히트는 의미 증거가 없을 때만 별도 후보(`SX-`)로 남으며 항상 `advisory`이고 finding이
되지 않습니다. 구문층이 `false_positive`로 설명한 히트(재전파·종료하는 fail-closed 핸들러,
검증된 경로 인자, 빈 값·플레이스홀더 비밀)는 후보로 올라가지 않고 `sast_triage.py`의 오탐 근거로만 쓰입니다.
정적분석 도구가 단어 단위로 잡는 항목이 스킬에서 "증거 없음"으로 사라지지 않게 하는 장치입니다.

`confirmed`로 승격하려면 증폭 근거가 필요합니다. 핸들러가 실패를 은폐하는 위험 sink
(`eval`, `exec`, `pickle.loads`, `yaml.load`, `subprocess`, `os.system`), `try` 본문의
보안 통제(락·인증·인가·서명·마스킹·암복호화), `True`가 허용을 뜻하는 불리언 계약,
또는 함수·모듈명의 보안 어휘(auth, mask, secret, security, encrypt 등) 중 하나 이상이
있어야 합니다. lock, token, filter는 약한 어휘로 기록만 되고 단독으로는 승격하지 않습니다.

**네 단계 판정** — 후보 처분은 `confirmed`(확정) / `advisory`(개선권고) /
`false_positive`(오탐) / `needs_review`(검토필요) 네 단계이며 모두 `severity`를 요구합니다.
개선권고는 가이드 위반이지만 악용 경로가 입증되지 않은 항목으로, finding을 만들지 않고
패치 대상도 아닙니다. 개선권고만 있는 항목의 커버리지 상태는 `not_found`이고
`advisory_count`가 0보다 큽니다. 브라우저의 **Advisories** 탭에서 파일별로 확인합니다.

### 회귀 측정

탐지 기준은 가이드 자체입니다. `tests/guide_examples/<control-id>/`에 Python 가이드 45개 항목의 예제 코드를 그대로 두고(PDF 추출로 깨진 들여쓰기만 복구), `tests/test_guide_examples.py`가 "안전하지 않은 코드 예시"는 해당 항목으로 탐지되고 "안전한 코드 예시"는 탐지되지 않음을 강제합니다. 코드 형태가 없어 수동 체크에 맡기는 예제는 테스트의 `MODEL_ONLY`에 이유와 함께 적혀 있습니다.

```bash
python3 tests/report_accuracy.py
```

`tests/rules/<control-id>/` 아래 합성 fixture(가이드 취약·가이드 안전·변수명 변경·함수 분리·단축 평가·잘못된 분기 guard)를 `expected.json`과 정확히 대조해 오탐·미탐 수를 출력합니다. 실제 업무 코드·변수명·경로는 포함하지 않습니다.

외부 정적분석(SAST) 이슈 목록이 있으면 실제 코드로도 측정할 수 있습니다.

```bash
python3 skills/secure-code-review/scripts/sast_triage.py issue.tsv --repo-root . \
  --golden issue_result.tsv --output draft.tsv
```

`issue.tsv`(no·이슈이름·파일경로·줄번호)의 건마다 분석기 증거를 찾아 `판정초안`(확정/개선권고/오탐/검토필요)과 근거를 `draft.tsv`에 씁니다. `단독탐지` 열은 이슈 목록 없이 스킬만 돌렸을 때도 같은 줄을 판정했는지(O/X)를 나타내며, 합계가 함께 출력됩니다. 이슈명은 control-routing의 항목 제목으로 매핑됩니다. `--golden`에 확정된 `issue_result.tsv`를 주면 이슈명×golden×초안 혼동행렬과 일치율을 출력하므로, 분석기 변경이 실제 코드에서 오탐·미탐을 어떻게 바꾸는지 회귀로 확인할 수 있습니다.

## 요구사항

- Claude Code, 또는 Codex 앱·Codex CLI
- Git
- Python 3.10 이상 (개발·테스트는 3.12에서 수행)
- localhost 브라우저를 열 수 있는 로컬 개발 환경

## 설치 방법 (Claude Code)

이 저장소 자체가 Claude Code marketplace입니다. marketplace를 등록한 뒤 플러그인을 설치합니다. GitHub에서 설치하면 기본 브랜치(`main`)의 내용이 들어옵니다.

```bash
claude plugin marketplace add hannabros/secure-code-review-skill
claude plugin install secure-code-review@secure-code-review
```

설치 상태와 컴포넌트 인벤토리를 확인합니다.

```bash
claude plugin list                        # secure-code-review@secure-code-review  ✔ enabled
claude plugin details secure-code-review  # Skills (1) secure-code-review
```

Claude Code 안에서는 `/plugin` 메뉴로도 같은 작업을 할 수 있습니다. 설치하거나 업데이트한 뒤에는 **새 세션**을 시작해야 스킬이 로드됩니다.

### 이미 설치한 플러그인 업데이트

설치본은 자동으로 바뀌지 않습니다. marketplace 카탈로그를 먼저 갱신한 뒤 플러그인을 업데이트합니다. 새 버전인지는 `.claude-plugin/plugin.json`의 `version`으로 판단하므로, 버전이 그대로면 내용이 달라도 갱신되지 않습니다.

```bash
claude plugin marketplace update secure-code-review
claude plugin update secure-code-review@secure-code-review
claude plugin list   # Version과 Status 확인
```

`Status: ✘ disabled`로 나오면 켭니다.

```bash
claude plugin enable secure-code-review@secure-code-review
```

### 설치하지 않고 작업 사본으로 실행하기

아직 `main`에 없는 브랜치나 수정 중인 소스를 바로 써 보려면, 검토할 프로젝트에서 `--plugin-dir`로 이 저장소 경로를 지정해 Claude Code를 시작합니다. 그 세션에만 로드되며 설치본과 marketplace 설정은 바뀌지 않습니다.

```bash
cd /path/to/project-to-review
claude --plugin-dir /absolute/path/to/secure-code-review-skill
```

### 로컬 사본을 marketplace로 설치하기

로컬 사본을 계속 설치본으로 쓰려면 절대 경로로 marketplace를 등록합니다. `.` 같은 상대 경로는 거부됩니다. 같은 이름(`secure-code-review`)의 marketplace가 이미 등록돼 있으면 먼저 제거합니다.

```bash
claude plugin marketplace add /absolute/path/to/secure-code-review-skill
claude plugin install secure-code-review@secure-code-review
```

소스를 수정한 뒤에는 `.claude-plugin/plugin.json`의 `version`을 올리고 위의 업데이트 절차를 그대로 따릅니다.

### 제거

```bash
claude plugin uninstall secure-code-review@secure-code-review
claude plugin marketplace remove secure-code-review
```

### Claude Code 사용 예

검토할 프로젝트 디렉터리에서 Claude Code를 열고 스킬을 호출합니다. 플러그인 스킬은 `플러그인:스킬` 이름으로 등록되므로 전체 이름은 `/secure-code-review:secure-code-review`이고, `/secure`까지 입력하면 자동완성 목록에 나옵니다.

```text
/secure-code-review:secure-code-review src/api/routes/app.py를 보안성 검토하고 localhost 리뷰 앱을 열어줘
```

진행 순서는 다음과 같습니다.

1. 대상 범위의 파일을 봉인하고 자동 후보를 뽑습니다.
2. 후보와 49개 항목의 수동 체크를 판정하고, 확정 건마다 교체 코드를 만듭니다.
3. 검증을 통과하면 `http://127.0.0.1:<port>/`의 리뷰 앱이 브라우저에 열립니다.
4. 앱에서 수정안을 골라 Apply하면 working tree에만 반영됩니다. stage와 commit은 하지 않습니다.

리뷰 앱 서버는 세션 안에서 실행되므로 검토를 마칠 때까지 세션을 닫지 않습니다.

## 설치 방법 (Codex)

### 방법 1: 스킬만 설치하기

보안 리뷰 기능을 빠르게 테스트하려면 이 방법을 권장합니다. Codex에서 다음과 같이 요청합니다.

```text
$skill-installer hannabros/secure-code-review-skill 저장소의 skills/secure-code-review 스킬을 설치해줘
```

또는 Codex에 포함된 skill installer를 터미널에서 직접 실행할 수 있습니다. 먼저 사용할 Python이 3.10 이상이며 정상 실행되는지 확인합니다.

```bash
python3 --version
python3 ~/.codex/skills/.system/skill-installer/scripts/install-skill-from-github.py \
  --repo hannabros/secure-code-review-skill \
  --path skills/secure-code-review
```

비공개 저장소라면 현재 Git 자격 증명이나 `GITHUB_TOKEN` 또는 `GH_TOKEN`이 필요합니다. 이미 `~/.codex/skills/secure-code-review`가 존재하면 설치 프로그램이 덮어쓰지 않고 중단합니다.

설치가 끝나면 **새 task를 시작**해야 Codex가 새 스킬을 인식합니다.

#### 설치가 종료 코드 137로 중단될 때

`python3 --version`도 `Killed` 또는 종료 코드 137로 끝난다면 installer나 저장소 문제가 아니라 선택된 Python 실행 파일의 문제입니다. 같은 명령을 반복하지 말고 Codex에 다음처럼 요청합니다.

```text
Codex workspace dependencies에서 정상 동작하는 Python 3.10+ 실행 파일을 찾고,
그 Python으로 skill-installer의 install-skill-from-github.py를 다시 실행해줘.
설치 후 ~/.codex/skills/secure-code-review/SKILL.md가 존재하는지도 검증해줘.
```

Codex 데스크톱의 번들 Python 경로는 설치 버전과 운영체제에 따라 달라질 수 있으므로 README에 사용자별 절대 경로를 고정하지 않습니다.

### 방법 2: 전체 플러그인을 personal marketplace에 설치하기

플러그인 manifest와 로컬 marketplace 설치 과정까지 함께 테스트하려면 저장소를 기본 플러그인 디렉터리에 clone합니다.

```bash
mkdir -p ~/plugins
git clone https://github.com/hannabros/secure-code-review-skill.git \
  ~/plugins/secure-code-review
```

그다음 Codex에서 기존 소스를 보존하도록 명시해 등록과 설치를 요청합니다.

```text
$plugin-creator ~/plugins/secure-code-review의 기존 파일을 덮어쓰지 말고 secure-code-review 플러그인을 personal marketplace에 등록하고 설치해줘
```

설치 상태는 다음 명령으로 확인합니다.

```bash
codex plugin list
```

출력에서 아래 항목이 `installed, enabled` 상태인지 확인합니다.

```text
secure-code-review@personal  installed, enabled
```

전체 플러그인 설치 후에도 새 task에서 테스트해야 합니다.

### 기존 설치본 업데이트

작업공간의 소스를 수정해도 이미 설치된 `~/.codex/skills/secure-code-review` 또는 personal plugin cache는 자동으로 바뀌지 않습니다. 플러그인 버전을 올린 뒤 Codex에서 다음처럼 요청해 재설치하고 새 task를 시작합니다.

```text
$plugin-creator 현재 secure-code-review 플러그인의 변경 내용을 반영하도록
cachebuster 버전으로 personal marketplace 설치본을 업데이트해줘.
```

스킬만 설치한 경우에는 기존 설치 디렉터리를 안전하게 백업 또는 제거한 다음 `$skill-installer`를 다시 실행해야 합니다. 작업 중인 저장소를 직접 삭제 대상으로 사용하지 마세요.

## 사용 방법

아래 예시는 Codex 표기입니다. Claude Code에서는 `$secure-code-review`를 `/secure-code-review:secure-code-review`로 바꿔 씁니다.

새 task에서 검토할 파일 또는 저장소를 지정합니다.

```text
$secure-code-review 이 저장소의 src/api/routes/app.py를 보안성 검토하고 localhost 리뷰 앱을 열어줘
```

저장소 전체를 검토하려면 다음처럼 요청합니다.

```text
$secure-code-review 현재 저장소를 2021 소프트웨어 가이드 전 항목으로 점검하고,
Python 파일은 2022 Python 가이드 전 항목도 함께 점검해줘.
모든 항목의 판정 근거와 발견 이슈의 수정 코드를 localhost 리뷰 앱에 보여줘.
```

리뷰 앱에서는 파일이 `src/api/routes/app.py:10-14`와 같은 저장소 상대 경로로 표시됩니다. 동일한 취약점이 두 가이드에 해당하면 finding 하나에 근거가 함께 표시됩니다. Findings에서는 수정 diff를 검토하고, Needs Review에서는 저장소만으로 확정할 수 없는 항목을 확인하며, Coverage에서는 49개 control 전체의 판정과 검토 파일·증적을 필터링할 수 있습니다. validator가 있는 finding만 `Apply 선택` 후 일괄 반영할 수 있습니다.

분석은 먼저 전수조사 manifest와 입력 template을 생성합니다.

```bash
python3 skills/secure-code-review/scripts/review_audit.py . \
  --output /tmp/secure-review-audit.json \
  --template /tmp/secure-review-input.json
```

manifest에는 Git-aware 전체 파일 인벤토리, 파일별 SHA-256·언어·라인 수, 49개 control, 자동 후보, 수동 체크와 scope gap이 포함됩니다. template의 모든 `pending` 항목을 최종 판정하고 다음 원장을 빠짐없이 채워야 합니다.

- `candidate_dispositions`: 자동 처분된 개선권고는 유지하고, 남은 후보를 `confirmed`, `advisory`, `false_positive`, `needs_review`로 판정
- `manual_check_dispositions`: 모든 적용 항목을 `found`, `passed`, `needs_review`로 판정하고 source/protection/sink 추적 기록
- `scope_gap_dispositions`: UTF-8 인덱싱 또는 Python AST 파싱이 불가능했던 파일을 직접 검토하거나 `needs_review`로 보존

완성된 입력은 manifest와 함께 실행합니다.

```bash
python3 skills/secure-code-review/scripts/review_app.py run \
  --repo-root /path/to/repository \
  --audit-manifest /tmp/secure-review-audit.json \
  --findings /tmp/secure-review-input.json
```

### 대규모 저장소에서 효율적으로 전수조사하는 방식

전수조사는 49개 항목마다 저장소를 다시 읽는 방식이 아닙니다.

1. 모든 대상 파일을 한 번 읽어 해시·언어·라인 인덱스를 만듭니다.
2. 여러 통제항목의 정규식 probe를 하나의 결합된 패스로 실행해 통계로 남기고, Python 분석기와 형태 탐지 후보를 병합합니다.
3. 후보를 control ID와 파일·라인별로 분류해 관련 코드 조각만 분석합니다.
4. 인증·인가 helper, 입력 경계, 파일/DB/네트워크 sink처럼 여러 항목에서 재사용되는 분석 결과를 공유합니다.
5. 카테고리와 디렉터리 단위로 나눠 분석하되 하나의 run-wide 원장에 결과를 병합합니다.
6. 리뷰 앱을 열기 직전에 manifest를 한 번 재생성해 파일 변경과 누락을 검증합니다.

따라서 파일 읽기와 후보 인덱싱은 코드 크기에 거의 선형으로 증가합니다. 사람 또는 모델의 정밀 분석 비용은 전체 코드량보다 후보 수와 신뢰 경계 수에 더 크게 비례합니다. 저장소가 매우 크면 동일 manifest를 유지한 채 `입력 검증`, `보안 기능`, `에러 처리` 같은 카테고리 및 디렉터리별로 나누어 처리하면 됩니다.

## 로컬 개발 테스트

저장소 루트에서 자동 테스트를 실행합니다.

```bash
python3 -m unittest discover -s tests -v
python3 -m py_compile \
  skills/secure-code-review/scripts/review_app.py \
  skills/secure-code-review/scripts/review_audit.py \
  skills/secure-code-review/scripts/review_plan.py \
  skills/secure-code-review/scripts/review_scope.py \
  skills/secure-code-review/scripts/security_scan.py
node --check skills/secure-code-review/assets/review-app/app.js
```

현재 테스트에는 49/45개 전 항목 ledger 생성, 단일 패스 파일 인벤토리 봉인, manifest 변경 감지, 미처분 후보·미완료 수동 체크 차단, 완료되지 않거나 누락된 coverage 차단, coverage-only 리뷰, Needs Review 보존, 언어·가이드 라우팅, Python 가이드의 비-Python 적용 차단, 다중 근거 병합, split diff, exact patch 적용, stale file·경로 이탈·symlink 차단 검증이 포함되어 있습니다.
Git 저장소 테스트에는 standard ignore 규칙에 걸린 untracked 파일 제외와, ignore 패턴에 이름이 일치하더라도 tracked 파일은 유지하는 검증도 포함됩니다.

## 안전장치

리뷰 앱은 다음 요청을 거부합니다.

- 검토 저장소 밖을 가리키는 경로
- symlink가 포함된 대상 경로
- `.git` 메타데이터 또는 Git standard ignore 규칙에 걸린 untracked 경로
- 리뷰 생성 후 내용이 변경된 파일
- 원본과 일치하지 않거나 여러 위치에 중복된 교체 대상
- 서로 겹치는 patch
- sealed review input과 더 이상 일치하지 않는 소스 코드
- 49개 control 중 누락되거나 `pending` 상태로 남은 coverage
- 해당 항목의 후보·probe가 히트한 파일을 `reviewed_files`에 넣지 않은 `not_found` coverage
- manifest의 전체 파일 scope hash와 일치하지 않는 coverage
- 처분하지 않은 자동 후보, 완료하지 않은 수동 통제 체크, 확인하지 않은 scope gap
- 분석 이후 파일이 추가·삭제·변경되어 stale 상태가 된 manifest
- finding과 coverage control ID·가이드 근거가 서로 연결되지 않은 입력

서버는 `127.0.0.1`에만 바인딩되고, 세션별 토큰을 요구합니다.
