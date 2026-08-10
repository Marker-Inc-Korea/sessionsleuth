# SessionSleuth 개발 설명 자료

## 한 문장 설명

SessionSleuth는 Codex나 Claude Code 대화에서 사용자의 유효한 요구사항을
복원하고, 맡긴 작업이 실제로 끝났는지 기계적 증거와 별도의 읽기 전용 검증
세션으로 확인하며, 아직 확인되지 않은 작업을 후속조치 목록으로 남기는 로컬
AI 작업 감독 도구입니다.

## 왜 개발했는가

에이전트 여러 개에 작업을 맡기면 구현 속도는 빨라지지만 사용자가 기억해야
하는 항목도 함께 늘어납니다.

- 무엇을 지시했는지;
- 에이전트가 무엇을 완료했다고 주장했는지;
- 마지막 수정 이후 테스트가 다시 실행됐는지;
- 일부 요구사항이 빠지지 않았는지;
- 어떤 작업을 다시 확인하거나 승인해야 하는지.

기존 세션 로그는 상세하지만 후속조치 목록이 아니고, 일반 코드 리뷰는 변경된
코드의 결함을 찾는 데 집중합니다. 명세 기반 개발 도구는 완료조건을 관리할 수
있지만 일상적인 한두 문장 작업에도 정식 명세 절차를 요구할 수 있습니다.
SessionSleuth는 기존 Codex와 Claude Code 사용법을 바꾸지 않고, 작업이 끝난
시점에 세션 로그와 작업폴더를 지정해 검증기를 한 번 실행하는 사용 흐름을
우선합니다. 목표를 다시 정리해 입력할 수도 있지만 필수는 아닙니다.

## 사용자는 누구인가

- 동시에 여러 Codex·Claude Code 작업을 맡기는 개발자;
- 여러 저장소의 AI 작업을 검토하는 테크리드와 프로젝트 책임자;
- 장시간 또는 야간 작업을 맡기고 다음 날 결과를 확인하는 사용자;
- 테스트 실행 여부와 완료 근거를 남겨야 하는 보안·품질 담당자.

한 번에 작은 수정 하나를 직접 지켜보는 사용자에게는 추가 절차의 이득이 작을
수 있습니다. 반대로 작업이 세 개 이상 병렬화되거나 세션을 다시 찾아가야 하는
상황에서는 inbox의 가치가 커집니다.

## 제품 구성

SessionSleuth는 서로 다른 네 가지 판단을 분리합니다.

| 기능 | 답하는 질문 | 방식 |
|---|---|---|
| 포렌식 | 에이전트가 어떤 행동과 주장을 기록했는가 | 로컬 세션 로그의 결정론적 분석 |
| 완료 게이트 | 마지막 수정 이후 필요한 검사가 성공했는가 | 훅·정책·Git 상태·CI 영수증 |
| 독립 목표 검증 | 지시한 목적과 완료조건이 충족됐는가 | 새 읽기 전용 Codex/Claude 세션 |
| 세션 요구사항 감사 | 대화에 묻힌 유효 요청이 무엇이며 모두 충족됐는가 | 새 요구사항 복원 문맥과 별도 workspace reviewer |

LLM 판정 하나로 모든 것을 합치지 않습니다. 테스트 통과와 의미 검증은 서로
다른 증거이며, 둘 중 하나가 다른 하나를 대체하지 않습니다.

## Codex에서 실제로 쓰는 흐름

Codex에 평소처럼 개발을 맡긴 뒤 세션 로그와 결과 폴더를 지정합니다.

```bash
sessionsleuth audit-session \
  /path/to/codex/rollout-session.jsonl \
  --workspace /path/to/workspace
```

첫 번째 새 모델 호출은 대화를 활성·대체·취소 요구사항으로 복원하고 각 항목을
사용자 메시지 ID에 연결합니다. 두 번째 새 읽기 전용 호출은 활성 요구사항만
현재 workspace와 대조합니다. 둘 다 실제 Codex 또는 Claude를 사용하며,
결정론적 코드는 자연어 의미를 대신 판정하지 않고 인용·스키마·상태 해시와
강등 조건을 검증합니다.

목표가 이미 명확하거나 세션 로그가 없으면 기존 수동 goal 흐름을 사용합니다.

```bash
sessionsleuth review \
  --goal "CSV 업로드에 크기 제한과 중복 행 거부를 추가한다" \
  --criterion "잘못된 형식과 제한 초과 파일을 거부한다" \
  --criterion "정상·중복 입력 회귀 테스트가 있다"
```

Codex 환경에서 실행하면 worker를 자동으로 Codex로 감지하고, Claude가 설치돼
있으면 새 Claude 세션을 우선 reviewer로 선택합니다. Claude가 필수인 것은
아닙니다. `auto`에서 Claude가 미인증·실행 실패 상태이면 새 Codex 세션으로 한
번 fallback하고 그 사실을 영수증에 남깁니다. Claude를 명시했다면 조용히 다른
reviewer로 바꾸지 않습니다. 다음처럼 처음부터 Codex를 선택할 수도 있습니다.

```bash
sessionsleuth review --goal-file task.md --reviewer codex
```

교차 제품 검증은 서로 다른 실패 성향을 이용하기 위한 기본 옵션입니다. 같은
제품의 새 세션도 구현 대화와 문맥을 분리한다는 효과는 있지만 독립성은 더
낮으므로 영수증에 `cross_vendor=false`로 남깁니다.

결과는 완료조건별로 다음 셋 중 하나입니다.

- `PASS`: 직접 확인할 구현·테스트 근거가 있음;
- `FAIL`: 충족되지 않은 구체적인 근거가 있음;
- `INDETERMINATE`: 모호하거나 확인 증거가 부족함.

```bash
sessionsleuth inbox
```

사용자가 다시 돌아왔을 때 검증 완료, 실패, 판단 필요, 실행 대기 작업을 한 번에
확인하는 것이 핵심 사용성입니다.

## 차별점

차별점은 새로운 LLM 코드 리뷰 모델을 만드는 데 있지 않습니다.

- 특정 에이전트 제품으로 작업 환경을 옮기지 않고 기존 Codex와 Claude Code를
  그대로 사용합니다.
- 정식 spec 문서가 없는 일상 작업도 최초 목표와 완료조건으로 기록합니다.
- 사용자가 목표를 다시 작성하지 않아도 여러 세션에서 유효한 요청과 대체된
  요청을 분리하고 원본 메시지 근거를 남깁니다.
- 코드 리뷰 결과를 일회성 출력으로 끝내지 않고 세션 밖 private inbox에
  보존합니다.
- 의미 판정 전에 테스트 최신성, 정책, CI, 정확한 Git 상태를 별도 증거로
  유지합니다.
- reviewer 실행 전후 tracked diff와 bounded untracked 내용을 해시하여 다른
  상태에 대한 판정을 재사용하지 못하게 합니다.
- Linux에서는 review 전 구간에 sticky filesystem mutation monitor를 두어 파일을
  수정했다가 원복해도 `INDETERMINATE`로 강등합니다.
- 모델의 `pass`보다 workspace 변조와 항목별 판정 규칙을 우선합니다.

즉 제품 포지션은 일반 코드 리뷰기가 아니라 **cross-agent delegation
supervisor**, 한국어로는 **AI 위임 작업 검증·후속조치 도구**에 가깝습니다.

## 실제 효과가 있는가

기술적으로는 실행 가능한 단계입니다. 설치된 Codex와 Claude CLI가 제공하는
비대화식 실행, 읽기 전용 도구, 구조화 JSON 출력을 사용하므로 별도 모델 학습이나
GPU가 필요하지 않습니다. 가짜 CLI를 사용한 통합 테스트로 다음을 검증합니다.

- Codex와 Claude 구조화 출력 adapter;
- 두 개의 독립 프로세스를 사용한 요구사항 복원과 구현 검증;
- 대체된 요구사항 연결, 사용자 메시지 근거, 불완전 로그 강제 강등;
- 모델 호출 전 credential·한국 전화번호 비식별 처리;
- 목표·review 영수증의 private 저장과 JSON Schema;
- 항목 누락·잘못된 JSON의 fail-closed 처리;
- reviewer 실행 중 workspace가 바뀌면 `PASS`를 `INDETERMINATE`로 강등;
- 수정 후 원복한 내용도 sticky mutation event로 검출;
- inbox 상태와 CLI 종료코드;
- 동일한 dirty 파일의 내용만 다시 바뀌는 경우까지 구분하는 상태 digest.

다만 이것은 제품 효과의 최종 증명이 아닙니다. 실제 사용성이 높다는 주장을
하려면 실작업 dogfood 데이터가 필요합니다.

## 현재 dogfood 결과

2026-08-09에 이번 기능 개발 자체를 하나의 goal로 등록하고 실제 reviewer를
실행했습니다.

1. Claude reviewer는 현재 shell이 미로그인 상태여서 모델 호출 전에 실패했고,
   goal은 사라지지 않고 `PENDING`으로 유지됐습니다.
2. 같은 provider의 새 Codex reviewer로 재실행한 결과, 전후 snapshot만으로는
   파일을 수정했다가 원복한 동시 변경을 잡지 못한다는 C2 `FAIL`을 발견했습니다.
3. review 전 구간 Linux inotify sticky monitor와 change-then-restore 회귀 테스트를
   추가했습니다.
4. 동일 goal을 다시 검증하자 네 criterion이 모두 `PASS`했고, 영수증은 endpoint
   unchanged, mutation monitor available, observed change 없음으로 schema 검증을
   통과했습니다.

이 사례는 reviewer가 실제 설계 결함을 한 번 찾아냈다는 점에서 사용 가능성을
보여줍니다. 그러나 한 사례이고 최종 reviewer도 Codex였으므로
`cross_vendor=false`입니다. Claude 로그인 후 같은 goal을 교차검증하고 더 많은
실작업에서 false-pass와 비용을 측정하기 전에는 일반적인 신뢰도 근거로
확대해서는 안 됩니다.

2026-08-10에는 비식별 합성 대화 4개 메시지를 실제 로그인된 Codex CLI의
`audit-session` 경로로 실행했습니다. 첫 실행은 활성 요구사항 10개를 복원했고,
workspace reviewer는 9개에 직접 근거를 찾았지만 현재 상태에 결합된 gate 영수증이나
신뢰할 실행 기록이 없어 전체 release validation 항목은 `INDETERMINATE`로
남겼습니다. 동시에 명시되지 않은 구현 세부사항을 material ambiguity로 과대
분류하는 문제가 발견됐습니다. material 항목을 Python이 전역 판정하지 않고 두
번째 semantic reviewer에 전달하도록 바꾸고 historian 기준을 조정한 뒤, 마지막
실호출은 묶음 요구사항 9개를 모두 high confidence로 복원하고 uncertainty 3개를
모두 non-material로 분류했습니다. 이 또한 prompt 교정 사례 1건이지 정확도 통계는
아닙니다.

## 운영 검증 지표

2주 동안 실제 맡긴 작업을 모두 `audit-session` 또는 `review`에 등록하고 다음 값을 기록하는 것이
권장됩니다.

| 지표 | 확인 목적 |
|---|---|
| 후속조치 포착률 | 사용자가 잊었던 작업을 inbox가 실제로 찾아주는가 |
| 검증 후 재수정률 | `PASS` 뒤 다시 열어야 했던 작업이 얼마나 되는가 |
| `INDETERMINATE` 비율 | 기준이 지나치게 보수적이거나 목표가 모호한가 |
| 작업당 시간·비용 | 검증 이득보다 대기와 API 비용이 크지 않은가 |
| reviewer 간 불일치 | Codex·Claude 판정이 자주 충돌하는가 |
| 수동 확인 절감 시간 | 사용자가 세션과 diff를 다시 읽는 시간이 줄었는가 |

초기 성공 기준은 높은 PASS 비율이 아닙니다. 놓친 후속조치를 발견하면서도
근거 없는 PASS가 적고, 사용자가 다시 읽어야 할 범위를 줄이는지가 중요합니다.

## 정직한 한계

- 별도 LLM도 요구사항을 오해할 수 있고, 구현 reviewer는 저장소의 prompt
  injection에 영향받을 수 있습니다. 요구사항 복원기는 빈 폴더에서 실행하지만
  이것이 모델 해석 정확도를 증명하지는 않습니다.
- 읽기 전용 검증은 배포 환경, 외부 서비스, 비공개 운영 요구를 직접 증명하지
  못합니다.
- 완료조건을 주지 않은 goal-only 검증은 구체적인 기준을 준 검증보다 약합니다.
- reviewer 호출 시 목표, bounded diff와 reviewer가 읽은 저장소 내용이 해당
  제공자에게 전송될 수 있습니다.
- 보안·배포 승인처럼 영향이 큰 결정은 trusted CI와 사람의 승인을 유지해야
  합니다.

따라서 SessionSleuth는 “AI가 AI를 검증하므로 정답”이라고 설명하면 안 됩니다.
정확한 설명은 “기계적 증거를 고정한 뒤 별도 문맥의 reviewer가 완료조건별
판정을 제공하고, 불확실한 작업을 잊히지 않게 남긴다”입니다.

## 내일 설명 순서

1. 문제: 에이전트에 여러 작업을 맡기면 구현보다 완료 여부 추적이 어려워진다.
2. 기존 기능: 세션 포렌식과 최신 테스트 완료 게이트를 먼저 만들었다.
3. 남은 공백: 테스트가 통과해도 자연어로 지시한 목적의 누락은 판단하지 못했다.
4. 개선: 대화 기반 요구사항 ledger, 별도 읽기 전용 reviewer, exact-state receipt,
   inbox를 추가했다.
5. 데모: Codex 작업 뒤 `sessionsleuth audit-session`과 `sessionsleuth inbox`를 실행한다.
6. 신뢰 범위: PASS를 정답으로 부르지 않고 기계적·의미·사람 판단을 분리한다.
7. 다음 검증: 2주 dogfood로 누락 포착률, 재수정률, 비용과 시간을 측정한다.

## 다음 개발 우선순위

1. 실작업 세션 cohort에서 요구사항 누락·대체 판정 정확도와 사용자 수정률을
   측정하는 calibration harness;
2. `FAIL`의 recommended action을 원 작업 에이전트에 반환하되 횟수와 권한을
   제한하는 repair loop;
3. 여러 저장소 inbox를 합치는 사용자 단위 dashboard;
4. 실제 작업 cohort의 익명 집계와 reviewer 불일치·false-pass 평가;
5. high-risk 목표에는 사람 승인 없이는 닫히지 않는 정책 gate.

자동 repair보다 실사용 측정과 요구사항 복원 오차의 교정 흐름을 먼저 만들어야
합니다. 사용자가 목표를 다시 길게 입력하는 마찰은 줄었지만, 모델이 복원한
ledger를 신뢰할 수 있는지는 별도의 cohort 근거가 필요합니다.
