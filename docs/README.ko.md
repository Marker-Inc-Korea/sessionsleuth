# SessionSleuth 한국어 소개

SessionSleuth는 AI 코딩 에이전트의 로컬 세션을 분석하고, 최신 검증 증거가
없는 성급한 완료를 제어하며, 맡긴 목표의 독립 검증과 후속조치를 관리하는
로컬 CLI입니다.

- **포렌식 모드**는 Claude Code와 Codex CLI가 이미 생성한 JSONL을 사후
  분석 가능한 증거 타임라인으로 변환합니다.
- **완료 게이트 모드**는 두 에이전트의 네이티브 훅에 연결하여 마지막 관련
  수정 이후 정책상 필요한 검증이 성공했는지 확인합니다. 선택적으로 별도의
  세션 요구사항 감사를 완료 조건에 연결할 수 있습니다.
- **위임 작업 검증 모드**는 목표와 완료조건을 private 상태에 기록하고, 새
  읽기 전용 Codex 또는 Claude Code 세션이 현재 구현을 항목별로 검토하게
  하며, 미완료 작업을 inbox에 남깁니다.
- **세션 요구사항 감사 모드**는 기존 대화에서 활성·대체·취소된 요청을 새
  모델 문맥으로 복원하고, 활성 요청만 별도의 새 reviewer가 작업폴더와
  대조하게 합니다.
- **Requirement-to-Proof 모드**는 복원한 활성 요구사항을 삭제하지 못하게
  원본 감사와 다시 대조하고, 파일 증거나 프로젝트 정책 check ID를 연결해
  작업공간 상태에 결합된 영수증을 만듭니다.

포렌식과 기본 결정적 완료 게이트에는 별도 SDK, 프록시, 모델 호출, 클라우드
전송, 데몬이 필요하지 않습니다. 위임 작업 검증과 세션 감사는 이미 설치·인증된
agent CLI를 호출합니다. 세션 감사에서는 비식별된 대화와 복원된 목표, 검토
단계에서는 저장소 증거가 provider로 전송될 수 있습니다. 세션 감사는 명령으로
직접 실행하거나, 사용자가 정책에서 명시적으로 활성화한 경우에만 Stop 훅에서
자동 실행됩니다. 모든 완료 게이트는 사용자가 설치해야 동작합니다.

## 왜 필요한가

코딩 에이전트는 파일 수정, 명령 실행, 네트워크 도구 호출, 자격증명 경로
접근을 할 수 있습니다. 문제가 생긴 뒤 원본 로그만 보면 다음 질문에
일관되게 답하기 어렵습니다.

- 어떤 도구를 어떤 순서로 호출했는가?
- 호출 결과가 성공인지 실패인지 기록되었는가?
- 마지막 수정 이후 실제 검증이 있었는가?
- 완료 주장과 기록된 실패가 충돌하지 않는가?
- 민감 경로 접근 뒤 네트워크 가능 동작이 이어졌는가?
- 보고서가 생성된 뒤 바뀌지 않았는가?
- 앞에서 요청했지만 뒤의 대화에 묻힌 작업은 없는가?

SessionSleuth는 이를 정규화하고, 각 탐지 결과에 근거 이벤트 ID를 연결하며,
사실 기반 탐지와 추론 기반 탐지를 구분합니다.

완료 게이트는 LLM에게 자신의 결과를 다시 평가하라고 요청하지 않습니다.
수정과 검증의 순서, 프로젝트 정책, 현재 Git 상태, 원문 없는 해시 체인
원장을 결합하여 판정합니다. 테스트가 과거에 한 번 성공했더라도 이후 코드가
바뀌면 해당 증거는 다시 필요해집니다.

## 한국 관점의 기능

이벤트와 명령 자체는 언어 독립적으로 처리합니다. 여기에 한국 환경에서
자주 필요한 다음 처리를 추가합니다.

- 한국어 지시 무시 및 시스템 프롬프트 공개 표현 탐지 후보;
- 한국어 완료, 테스트 통과, 오류 없음 주장과 검증 기록 비교;
- 주민등록번호, 국내 휴대전화 번호, 이메일의 기본 비식별 처리;
- 제거한 저엔트로 개인정보의 짧은 해시도 남기지 않는 타입 전용 마커.

이는 한국어 문장을 이해하는 범용 LLM 판정기가 아닙니다. 공개된 정규식과
구조 규칙으로 재현 가능한 1차 포렌식 분류를 수행합니다.

## 빠른 사용

```bash
git clone https://github.com/Marker-Inc-Korea/sessionsleuth.git
cd sessionsleuth
python -m pip install .
sessionsleuth demo
sessionsleuth doctor
sessionsleuth inspect --last --output case-001
```

`demo`는 모델이나 네트워크를 호출하지 않는 합성 예제입니다. 실제 프로젝트에서는
먼저 변경 내용을 확인한 뒤 advisory 훅을 설치할 수 있습니다.

```bash
cd /path/to/workspace
sessionsleuth init --agent auto --dry-run
sessionsleuth init --agent auto
```

의미 기반 자동 세션 감사는 기본값이 `off`입니다. 비용과 개인정보 전송 범위를
검토한 뒤 `--session-audit advisory`로 별도 활성화합니다.

기존 대화 전체의 요청을 다시 입력하지 않고 현재 작업 결과와 대조하려면 먼저
작업폴더만 지정합니다. 활성 Codex가 있으면 정확한 thread를, 일반 터미널에서는
기록된 작업 경로가 일치하는 최근 세션을 선택합니다.

```bash
sessionsleuth verify-current --workspace /path/to/workspace
```

일치하는 세션이 없거나 상위 폴더에서 여러 프로젝트를 작업했다면 임의로 추측하지
않습니다. 정확한 로그를 `--source`로 지정합니다.

```bash
sessionsleuth verify-current --workspace /path/to/workspace \
  --source /path/to/codex/rollout-session.jsonl
```

여러 로그를 직접 제어하려면 이전 세션부터 최신 세션 순서로 `audit-session`에
나열합니다.

```bash
sessionsleuth audit-session --current \
  --workspace /path/to/workspace

# 저수준 명령에서는 정확한 로그 경로를 지정합니다.
sessionsleuth audit-session \
  /path/to/codex/rollout-session.jsonl \
  --workspace /path/to/workspace
sessionsleuth inbox
```

`--current`는 활성 Codex가 자식 프로세스로 실행할 때 전달하는
`CODEX_THREAD_ID`와 파일명을 정확히 대조합니다. 공유 계정의 가장 최신 파일을
추측하지 않습니다. 별도 터미널이나 Claude Code에서는 정확한 JSONL 경로를
지정해야 합니다. `verify-current`는 일반 터미널에서도 작업 경로가 정확히 일치할
때만 최근 세션을 선택합니다.

요구사항 해석과 구현 판정은 실제 Codex 또는 Claude Code의 서로 분리된 새
호출이 수행합니다. Python 규칙은 자연어 정답을 흉내 내지 않고, 인용한 사용자
메시지 ID, 출력 스키마, 전후 작업공간 해시, 변경 감시, 보수적 판정 합성만
강제합니다. 불완전한 로그와 낮은 신뢰도의 활성 요구사항은 모델이 통과시켜도
`INDETERMINATE`입니다. 중대한 목표 모호성은 Python이 의미 판정하지 않고 두 번째
semantic reviewer의 명시적 constraint로 전달하며 영수증에도 남깁니다. 자세한 내용은
[세션 요구사항 감사](SESSION_AUDIT.md)를 확인하십시오.

세션 감사 후 활성 요구사항별 결정적 증거를 연결할 수 있습니다.

```bash
sessionsleuth proof init --workspace /path/to/workspace \
  --output /path/to/proof-plan.json \
  --proof R1=file_exists:docs/runbook.md \
  --proof R2=policy_check:python-tests
sessionsleuth proof verify /path/to/proof-plan.json \
  --workspace /path/to/workspace \
  --format json --output /path/outside-workspace/proof-receipt.json
sessionsleuth proof receipt-verify /path/outside-workspace/proof-receipt.json \
  --plan /path/to/proof-plan.json --workspace /path/to/workspace
```

정책 검사는 사용자가 `--run-trusted-policy-checks`를 명시한 경우에만 실행합니다.
계획 파일에는 임의 명령을 넣을 수 없고 검증된 정책의 check ID만 참조할 수
있습니다. 다만 특정 파일 검사가 자연어 요구사항을 충분히 증명하는지는 결정적
코드가 판단할 수 없으므로 증거 매핑은 사람 또는 조직 정책이 검토해야 하며,
별도 LLM reviewer의 의미 검증을 대체하지 않습니다. 자세한 내용은
[Requirement-to-Proof](REQUIREMENT_PROOF.md)를 확인하십시오.

Codex나 Claude Code 작업이 끝난 뒤 맡긴 목적 자체를 검증하려면 다음을
실행합니다.

```bash
sessionsleuth review \
  --goal "CSV 업로드에 크기 제한과 중복 행 거부를 추가한다" \
  --criterion "잘못된 형식과 제한 초과 파일을 거부한다" \
  --criterion "정상·중복 입력 회귀 테스트가 있다"
sessionsleuth inbox
```

현재 Codex 환경에서 실행하면 worker를 자동 감지하고, Claude가 설치되어 있으면
새 Claude 검증 세션을 우선 선택합니다. 교차검증이 필수는 아니며
`--reviewer codex`로 별도의 새 Codex 문맥을 사용할 수도 있습니다. reviewer의
`PASS`는 정답으로 취급하지 않습니다. Git이면 tracked diff와 bounded untracked
내용을, 일반 로컬 폴더이면 bounded 최종 파일·디렉터리 상태를 다시 해시합니다.
non-Git review에는 `git init`이 필요하지 않지만 특정 세션의 변경 귀속은
보장하지 않습니다. 검증 중 workspace가 바뀌면 결과를
`INDETERMINATE`로 강등합니다. Linux에서는 수정 후 원복도 sticky filesystem
event로 탐지하며, 해당 monitor를 구성할 수 없으면 semantic `PASS`를 유지하지
않습니다.

Codex와 Claude Code가 모두 설치된 고위험 작업은 `--reviewer consensus`로 두
검토자의 동의를 요구할 수 있습니다. 기준별 판정이 다르면 통과로 합치지 않고
`INDETERMINATE`로 남깁니다.

현재 저장소에 advisory 완료 게이트를 설치하려면 다음을 실행합니다.

```bash
sessionsleuth setup --agent auto --scope project --mode advisory
sessionsleuth status
```

사람이 매번 감사 명령을 실행하지 않고 에이전트의 완료 시점에 자동으로 확인해
보려면 의미 검증 계층을 별도로 활성화합니다. 먼저 advisory로 실제 지연·비용과
판정 결과를 확인하는 것을 권장합니다.

```bash
sessionsleuth setup --agent auto --scope project --mode advisory \
  --session-audit advisory --session-max-retries 2
```

두 공급자의 검토를 모두 요구하려면 `--session-reviewer consensus`를 추가합니다.
일반 모드는 요구사항 복원과 검토에 두 번, 합의 모드는 검토자 하나가 추가되어
최대 세 번의 provider 호출이 발생할 수 있습니다.

이 모드에서는 사용자 요청이나 서브에이전트 작업, workspace 변경 이후의 감사
통과 영수증이 없을 때만 새 요구사항 복원기와 별도 read-only reviewer가
실행됩니다. 실패 또는 판단 불가는 작업 중인 메인 에이전트에 다시 전달되어
수정과 재검증을 유도하고, 같은 상태가 반복되면 무한 루프 대신
`NEEDS_REVIEW`로 사람에게 넘깁니다. 즉 사람이 모든 서브에이전트를 관리하는
구조가 아니라, 에이전트가 자동으로 수정할 수 없는 예외만 사람이 확인하는
구조를 목표로 합니다.

여러 프로젝트의 후속 작업은 경로를 노출하지 않는 통합 현황으로 볼 수 있습니다.

```bash
sessionsleuth dashboard --workspace ../api --workspace ../web
```

세션과 프로젝트가 늘어난 뒤에도 요청·증거·판정의 연결을 추적하려면 포렌식
온톨로지 그래프를 만들 수 있습니다.

```bash
sessionsleuth ontology build --workspace ../api --workspace ../web \
  --output agent-forensics.json
sessionsleuth ontology query agent-forensics.json --open-requirements
sessionsleuth ontology query agent-forensics.json --reverification-plan
```

기본 그래프에는 요청·요구사항·검토 요약·세션 ID·파일명·작업 경로 원문이
들어가지 않습니다. `--include-content`와 `--show-paths`를 명시한 경우에만 각각
공개됩니다. 이는 OWL/RDF 추론 엔진이 아니라 SessionSleuth의 검증된 상태를
연결하는 버전형 JSON 온톨로지 계약입니다. 자세한 범위는
[AI Agent Forensics Ontology](ONTOLOGY.md)를 확인하십시오.

검증된 현재 작업공간 상태와 보관된 요청·검토·게이트·CI 증거, 명시적으로 선택한
배포 산출물을 하나의 private case로 묶을 수 있습니다. 출력 경로는 검증 대상
작업공간 밖이어야 합니다.

```bash
sessionsleuth case build --workspace . --output ../release-case \
  --artifact wheel=dist/package.whl --artifact sbom=dist/sbom.spdx.json
sessionsleuth case verify ../release-case --workspace .
```

HMAC을 사용할 경우 키는 case 밖에서 관리하고 두 명령 모두에
`--hmac-key-file`을 지정합니다. 자세한 범위는
[Completion Evidence Case](EVIDENCE_CASE.md)를 확인하십시오.

검증된 case를 별도의 새 reviewer 근거로 재사용할 수도 있습니다.

```bash
sessionsleuth review --goal-id GOAL_ID --reviewer codex \
  --evidence-case ../release-case \
  --evidence-case-hmac-key-file /secure/case.key
```

case 무결성과 현재 작업공간 결합은 goal 생성 및 provider 호출 전에 검사됩니다.
reviewer에는 case 원문이나 산출물 파일이 아니라 검증 상태, 현재 gate/CI check ID,
record 수, 산출물 role·크기·해시만 제한적으로 전달됩니다. 산출물 존재 자체는 동작
정확성의 증명이 아니므로 근거가 부족한 criterion은 계속 `INDETERMINATE`입니다.

실제 작업 정확도는 사람이 독립적으로 검토한 세션 감사 라벨로 측정합니다.
자동 생성 라벨은 그대로 점수화할 수 없으며, 자세한 계약과 지표는
[실작업 Calibration](CALIBRATION.md)을 확인하십시오.

저장소에는 두 가지 Codex Skill도 포함합니다. `audit-agent-session`은 이미 끝난
세션을 한 번 감사할 때 사용하고, `assure-agent-completion`은 일회성 감사와
프로젝트 상시 완료 게이트 중 적절한 경로를 선택하고 제한된 재검증 절차를
따르도록 안내합니다. 실제 증거 수집과 판정 기록은 Skill 프롬프트가 아니라
SessionSleuth CLI와 훅이 담당합니다.

`setup`은 기존 `.claude/settings.json`과 `.codex/hooks.json`을 보존하여
병합하고, 실제 변경 전 원본 백업을 생성합니다. 프로젝트 정책은
`.sessionsleuth/policy.json`이며 다음과 같이 검증하거나 강제 모드로 초기화할
수 있습니다.

```bash
sessionsleuth policy init --mode enforce
sessionsleuth policy validate
sessionsleuth policy audit --show-paths
sessionsleuth policy audit --fail-on-fallback --format json
```

`policy audit`은 파일 내용이나 정책 명령을 실행하지 않고 Git 추적 경로만
제한적으로 읽습니다. 각 경로를 명시적 필수 검사, 검토된 예외, 일반 fallback
검사 대상으로 분류합니다. 기본 출력은 경로명 대신 해시만 포함하며,
`--show-paths`를 지정한 경우에만 최대 50개의 fallback 경로 샘플을 표시합니다.
CI에서는 `--fail-on-fallback`으로 명시적 정책에 포함되지 않은 파일 유형을
차단할 수 있습니다.

정책의 `mode`나 재시도 한도를 운영에 적용하기 전, 현재 workspace의 private
원장 cohort에서 과거 Stop 판정이 어떻게 달라지는지 재계산할 수 있습니다.

```bash
sessionsleuth policy replay --baseline baseline-policy.json \
  --candidate candidate-policy.json --fail-on-indeterminate
```

원장은 개인정보 최소화를 위해 원문 파일 경로와 명령을 저장하지 않습니다.
따라서 경로 매핑, 예외 패턴, 필수 검사 명령이 달라지면 결과를 추측하지 않고
`indeterminate`로 표시합니다. 외부 CI 영수증에 의존했던 과거 판정도 원장만으로
재현되지 않으므로 새 검증이나 advisory shadow 운영이 필요합니다. 세부 기준은
[정책 리플레이 문서](POLICY_REPLAY.md)를 확인하십시오.

CI 결과는 파일이 존재한다는 이유만으로 신뢰하지 않습니다. 저장소별
`.sessionsleuth/ci-trust.json`에서 repository, check ID, 최대 유효기간과
검증 방식을 먼저 고정하고, 동일한 정책과 Git commit에 결합된 증거만 로컬
영수증으로 가져옵니다.

```bash
sessionsleuth ci trust-init --issuer trusted-ci --kind hmac-sha256 \
  --repository Marker-Inc-Korea/sessionsleuth --check-id python-tests \
  --hmac-key-file /secure/session-ci.key
sessionsleuth ci emit --check python-tests=passed \
  --hmac-key-file /secure/session-ci.key --output ci-evidence.json
sessionsleuth ci verify ci-evidence.json --issuer trusted-ci \
  --hmac-key-file /secure/session-ci.key
sessionsleuth ci status
```

GitHub은 정확한 signer workflow와 source ref를 고정한 artifact attestation을
사용할 수 있습니다. GitLab·범용 HMAC은 공유 키 보유자가 증거를 위조할 수
있으므로 디지털 서명이나 부인 방지로 표현해서는 안 됩니다. 현재 worktree가
더티하면 유효한 영수증이 있어도 게이트에는 사용할 수 없습니다. 자세한
설정과 한계는 [CI 증거 문서](CI_EVIDENCE.md)를 확인하십시오.

결정적 훅은 정책에 적힌 검사 명령을 직접 실행하지 않습니다. 에이전트가 네이티브 도구로
실행한 성공 결과만 증거로 인정하므로, 저장소 정책이 설치 순간 임의 코드를
실행하게 만들 수 없습니다. 같은 미해결 상태를 최대 횟수만큼 차단한 뒤에는
무한 반복 대신 `NEEDS_REVIEW` 영수증을 남깁니다.

반면 `session_audit`을 활성화하면 Stop 훅이 설치된 Codex 또는 Claude Code CLI를
통해 provider-backed 검토를 실행합니다. 프로젝트 정책에 timeout, 비용 한도,
extractor, reviewer와 재시도 횟수를 모두 명시하며, 기본값은 `off`입니다.

현재 SessionSleuth는 독립 공개 저장소의 Research Preview이며 PyPI에는 배포하지
않았습니다. CLI와 패키지 빌드는 CI로 검증하지만, 상위 agent의 비공개 로컬 로그
형식이 바뀌면 adapter 업데이트가 필요할 수 있습니다.

위임 작업 검증과 세션 요구사항 감사는 experimental workflow입니다. 가짜 Codex·Claude 실행파일을
사용한 adapter, 스키마, 상태 결합, fail-closed 회귀 테스트는 갖추었지만 실제
개발자 cohort의 false-pass, 재수정률, 시간·비용은 아직 측정해야 합니다.

포렌식 온톨로지도 experimental workflow입니다. 관계마다 출처 문서 해시를
남기지만, LLM이 복원한 요구사항이나 대체 관계가 의미적으로 정답임을 증명하지는
않습니다.

Completion evidence case는 현재 상태와 증거·배포 산출물의 결합을 재검증할 수
있게 하지만, 테스트 자체의 충분성이나 LLM 판정의 정답성을 증명하지는 않습니다.

리포트는 JSON, Markdown, 단독 실행 HTML로 생성됩니다. 원문 메시지,
reasoning, tool result 본문은 공개 리포트 계약에 포함하지 않습니다. 다만
명령 형태, 축약된 경로, 시간, 모델, 세션 ID와 같은 운영 메타데이터는 남기
때문에 외부 공유 전 별도 검토가 필요합니다.

완료 게이트의 로컬 원장은 더 엄격하게 최소화되어 있습니다. 프롬프트,
마지막 답변, transcript 경로, 명령 문자열, 파일 경로, 도구 입출력을 저장하지
않고 정책 ID, 상태, 개수, domain-separated hash, Git 상태 digest만 mode
`0600` 파일에 남깁니다.

반면 위임 작업 inbox는 후속조치를 위해 목표, 완료조건, reviewer 요약, 근거와
권장 행동을 private mode `0600` 파일에 의도적으로 저장합니다. 민감한 업무
내용이 포함될 수 있으므로 외부 공유용 리포트로 취급해서는 안 됩니다.

## 신뢰 범위

`fact`는 로컬 로그에 해당 패턴이 기록되었다는 의미이고, 실행 의도나 실제
피해를 확정하지 않습니다. `inference`는 함께 검토할 사건 순서를 제시하는
것이지 인과관계 증명이 아닙니다. 탐지가 없다는 사실도 사고가 없다는
증거가 아닙니다.

해시 체인은 리포트 내부 변경을 검출하지만 원본 로그 생성자를 인증하지
않습니다. HMAC을 사용할 때에도 조직이 키와 케이스 정책을 리포트 외부에서
관리해야 합니다.

세부 기준은 [규칙 문서](RULES.md), [검증 문서](VALIDATION.md),
[완료 게이트 문서](GATE.md), [CI 증거 문서](CI_EVIDENCE.md),
[정책 리플레이 문서](POLICY_REPLAY.md), [위협 모델](THREAT_MODEL.md)을
확인하십시오. 개발 목적, 실제 사용 흐름, 데모 설명과 dogfood 지표는
[한국어 제품 설명 자료](PRODUCT_BRIEF.ko.md)에 정리되어 있습니다.
