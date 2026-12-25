# DataRelay Reach — 사용자 업무 흐름 시험 실행서

개정 2026-12-25 KST (최종 운영 방침 반영). [최종 실행·통합 방침](REACH_E2E_FINAL_EXECUTION_POLICY.md)을 함께 읽는다. 소스 기준 `55e6c24`(Draft PR #130). 이 문서와 도구는 시험 계획과 기록 장치다. 시험 결과가 아니며 어떤 PASS도 주지 않는다. 상위 계약은 [FULL_USER_E2E](FULL_USER_E2E.md), [SURFACE_RECONCILIATION](SURFACE_RECONCILIATION.md), [TEST_PLAN](TEST_PLAN.md), [A4 요청문](A4_E2E_REQUESTS.md)이고, 어긋나면 상위 계약이 맞다.

## 1. 구성

| 파일 | 역할 |
|---|---|
| `tools/reach_user_journey_spec.py` | 사람이 쓴 내용: 업무 단계, 확인 항목, 선행 조건, 관문 문구와 확인 항목의 연결 |
| `tools/reach_user_journey_reviewed.json` | 사람이 다시 읽고 인정한 계약 문구와 도구 스키마의 지문 |
| `tools/reach_user_journey_plan.py` | 계약과 소스를 읽어 빠진 것이 있으면 만들기를 거부. `check`, `write`, `accept`, `inventory`, `schedule` |
| `tools/reach_user_journey_run.py` | 실행 한 번의 원장: 일감 배정, 결과 기록, 재개, 정리, 시간, 관문 요약 |
| [REACH_USER_JOURNEY_MATRIX](REACH_USER_JOURNEY_MATRIX.md), `reach-user-journey-plan.json`, `reach-user-journey-progress-template.json` | 생성물. 손으로 고치지 않는다 |

추적 단위는 **셀**이다. 셀 하나는 확인 항목 하나를 클라이언트 하나와 대상 하나에서 본 것이다. 단계 하나가 끝났다는 말은 쓰지 않는다.

## 2. 실행 전에 알아야 할 사실 (2026-12-25 확인)

- 후보가 회원에게 제공하는 프로필은 4개, 도구는 35개다. 계약 파일의 나머지 프로필 10개와 도구 6개(`search_operations`, `describe_operation`, `native_inspect_object`, `native_search_events`, `native_count_events`, `native_post_install_audit`)는 예전 게이트웨이의 고정 기록이라 실사용 시험을 할 수 없다. 회귀 시험만 한다.
- Native API로 할 수 있는 일은 `execute_operation`의 16개 작업과 `native_preview_query`뿐이다. 고정된 66개 작업은 배포된 worker가 실행하지 않는다. 필드 찾기, 이벤트 검색(F-07), 설치 후 점검은 화면으로 하고 화면 작업으로 기록한다.
- 쓰기는 쓰기 이력이 준비된 Core에서, 설정(`native_write_tenants`, `native_change_actions`)에 상시로 있거나 한 Work에만 열어 준 것(`reach-core native-writes open`: 회원, 연결, Work, 테넌트, 작업, 대상, 시간)일 때만 나간다. dev에는 둘 다 없다. 시험은 뒤의 방법으로 한다. 재시작이 필요 없고 다른 Work에는 열리지 않는다. 단계 J04.02부터 J04.05, J05.04, J05.05는 승인이 먼저다. [REACH_OPERATIONS](REACH_OPERATIONS.md)의 "Writes to a product"를 따른다.
- dev의 한도는 브라우저 10개, Windows 세션 전체 2개와 회원당 1개, 등록 회원 3명이다. 5명, 10명, 24시간 혼합 시험은 사람과 자원이 정해져야 한다.
- Windows 세션은 그것을 연 Work의 것이다. 자동 재연결은 없다.
- 백업을 복원해도 그 뒤에 끝낸 연결, 로그인, Work, 팀 자격은 되살아나지 않아야 한다(DECISIONS, REACH_OPERATIONS).
- 목표 실행 체계는 ChatGPT와 Claude 모두 실제 사용자 역할을 수행하고 별도의 독립 판정자가 증거를 검토하는 방식이다. **현재 구현은 아직 CHATGPT_CHAT만 정식 실행·판정 가능**하며 Claude는 pilot과 실제 Claude 클라이언트 증거를 담당한다. 프로필·증거 스키마·검증기가 함께 개정되어 부정 시험을 통과하기 전에는 기존 형식과 검사를 우회하지 않는다. 최종 방침 문서 §3을 따른다.
- 정식 실행은 두 계약과 이 계획이 후보 커밋 안에 들어 있어야 시작된다. 이 브랜치를 최종 후보에 먼저 합친다.

## 3. 시작

```sh
python3 -B tools/reach_user_journey_plan.py check
export REACH_RUN=/home/aella/reach-runs/<이름>          # 저장소 밖, 0700
python3 -B tools/reach_user_journey_run.py init "$REACH_RUN" --candidate <40자> --served <40자> --runtime CLAUDE_CHAT
python3 -B tools/reach_user_journey_run.py prereq SERVED open --note "배포와 J00.01 확인"
python3 -B tools/reach_user_journey_run.py next --client CLAUDE
```

`init`은 계획을 복사해 고정한다. 실행 도중 저장소의 계획이 바뀌어도 이 실행은 바뀌지 않는다. 후보가 바뀌면 새로 `init`한다. 정식 실행은 `--mode formal`이며 후보, 배포본, 저장소 HEAD가 같고 변경이 없고 실행자가 프로필과 같을 때만 시작된다.

## 4. 한 단계를 하는 순서

1. `claim J05.01 --who claude-1`: 단계와 자원 잠금을 함께 잡는다. 오래 걸리면 같은 명령으로 늘린다.
2. `card J05.01 --for actor`: 사용자 역할에게 줄 말이다. 도구 이름과 기대 결과가 없다. 정식 실행에서 사용자 역할은 매트릭스, 소스, 시험을 먼저 보지 않는다.
3. 실제 클라이언트와 화면에서 업무를 끝까지 한다. 기능 하나를 보고 멈추지 않는다.
4. `card J05.01 --for auditor`: 판정하는 쪽이 셀별 기대 결과와 대조한다.
5. 결과를 한 묶음으로 `record`한다. 한 번의 행동으로 여러 항목이 증명되면 한 묶음에 함께 적거나 `reuse`한다.
6. `release`.

```json
{"actor":"claude-1","step":"J05.01","client":"CLAUDE","client_version":"Claude 웹, Chrome 1xx, macOS",
 "scope":{"target":"APAC","people":[{"alias":"m1","role":"M"}],"works":["ws_0123abcd"],"account":"a1","tenant":"rick-test","target_build":"…","starting_state":"…"},
 "started":"2026-12-26T01:00:00Z","ended":"2026-12-26T01:12:00Z",
 "minutes":{"act":6,"upstream":2,"human":1,"report":3},
 "evidence":[{"path":"/…/case-list.png","what":"UI의 Case 목록"}],
 "results":[{"cell":"J05-01-A_CLAUDE_APAC","outcome":"PASS","level":"L3","observed":"…","readback":"…","evidence":[0]}]}
```

원장이 거부하는 것: 증거 없는 PASS, 요구보다 낮은 수준의 PASS, 두 번째 방법으로 보지 않은 결과, 기대 문구를 그대로 옮긴 관찰, 다른 클라이언트나 대상의 결과, 필요한 역할·Work·인원이 모자란 결과, 앱 버전·계정·테넌트·제품 빌드·시작 상태가 없는 결과, 실제 효과를 확정하지 않은 쓰기 결과, 만든 것을 등록하고 없애지 않은 정리 결과, 화면 증거로 채운 Native 결과, 실행 시작 전의 결과, 비밀번호나 토큰으로 보이는 내용. 하나라도 걸리면 묶음 전체가 저장되지 않는다.

## 5. 결과의 뜻

| 상태 | 쓰는 때 |
|---|---|
| NOT_RUN | 아직 결과가 없다. 시간이 모자라거나 채팅이 끊긴 것도 여기다 |
| PASS | 요구한 수준에서 보았고 증거가 있다 |
| FAIL | 제품이 기대와 다르다. 발견 사항이 함께 있어야 한다 |
| PARTIAL | 일부만 보았거나 요구보다 낮은 수준에서 보았다 |
| BLOCKED | 그 셀에 필요한 승인, 로그인, 사람, 계정, 호스트, 대상, 결정이 없다. 실제로 해 본 것을 적는다. 조건이 생기면 `prereq … open`으로 다시 열린다 |

- 한 번 FAIL이 난 셀은 다시 통과해도 `passed_after_a_failure`에 남고 관문은 PASS가 되지 않는다. 고친 뒤에는 새 후보로 새로 실행한다.
- `SOC-T05`는 미확인 Native AI 필드 쓰기(GAP)로 남는다. `S03`과 `T09`의 고정 차단은 2026-12-25에 계약 원문과 다시 대조하고 풀었다. 두 관문은 이제 셀의 결과로만 정해진다. S03: 예전 `search_operations`, `describe_operation`이 하던 일은 `tools/list`에 실린 `execute_operation`의 작업 목록과 설명이 한다. 그것으로 충분한지는 J00.03-g가 두 클라이언트에서 정한다(작업 이름을 알려 주지 않는다). 부족하면 FAIL이고 제품 결함이다. T09: 원문은 실제 제공하는 Native API의 실환경 시험과 66개 동결 계약의 fixture 회귀를 구분한다. 66개를 모두 실환경에서 부르라는 요구가 아니다.
- L1, L2(시험 장치)와 L3(실제 사용자)를 섞지 않는다. 시험 장치는 사용자를 대신하지 않는다.

## 6. 되돌릴 수 없는 일

- **쓰기**는 보내기 전에 `effect begin <request_id>`로 적고 결과를 `effect settle`로 닫는다. `UNKNOWN`이면 같은 대상에 다시 보낼 수 없고, `request_id`로 읽어서 확정한다. 확정 전에는 그 셀이 PASS가 될 수 없다.
- Run Now, 활성화, 댓글, 태그, 상태 변경은 모두 실제 효과다. 미리보기로 취급하지 않는다. Case #1087과 #1089에는 더 쓰지 않는다.
- **만든 것**은 `own add`, 없앤 뒤 다시 읽어 `own end`. 열린 것이 있으면 정리 항목이 PASS가 되지 않는다.
- **끊은 접근**은 `ended add` 뒤 곧바로, 재시작, 업그레이드, 되돌리기, 복원 뒤에 각각 `ended probe … denied|alive`. 일곱 종류(연결, 포털 로그인, Work, 대상 로그인, 팀 자격, 역할, 초대)를 모두 시도해야 J09.06이 통과한다. `alive`는 곧바로 P0 발견 사항이 된다.
- 다른 채팅의 Work와 로그인은 건드리지 않는다. 배포, 재시작, 복원, 부하는 승인된 조용한 시간에만 한다. `ALLOW_SESSION_LOSS`는 쓰지 않는다. 새 VM, 컨테이너, 클라우드 호스트를 만들지 않는다. 비밀번호와 인증번호는 사람만 로그인 화면에 입력한다.

## 7. 나란히 하기

- 먼저 J08.06이다. 같은 계정으로 연 두 Work가 제품 쪽에서 테넌트 선택을 나눠 쓰는지 읽기만으로 확인한다. 나눠 쓰면 그 계정의 일은 차례로 한다.
- 함께 해도 되는 것: 서로 다른 사이트의 읽기, 서로 다른 클라이언트의 보고서, 포털 작업과 공개 웹, 시험 장치 회귀(다른 호스트). 24시간 혼합 시험과 독립 작업은 별도의 승인된 자원에서만 병행한다. 측정 호스트에서는 계획에 없는 작업을 중지하거나 예약을 다른 시간으로 옮긴다(다른 작업자의 프로세스는 종료하지 않는다).
- 함께 하면 안 되는 것은 단계의 잠금(`X`)에 있다: 시험 테넌트 쓰기, Windows PC, 사람 한 명의 로그인, 한 회원의 전체 로그아웃, 서비스 재시작, 부하 측정.
- 로그인은 대상마다 한 번이면 된다. 저장된 로그인은 다른 Work와 클라이언트에서 쓴다. 로그인 자체가 시험인 단계(J01.05, J01.07, J01.08, J08.05)는 다른 단계가 끝난 뒤에 몰아서 한다.
- 브라우저는 15분 동안 쓰지 않으면 닫힌다. 다음 호출이 로그인 없이 되살리지만 화면은 다시 열어야 한다.

## 8. 순서와 시간

현재 모델의 28단계 약 2시간, 54단계 약 5시간 반, 전체 필수 64단계 약 33시간은 가정값이다. 실제 사용자 시험은 455개 필수 셀 전부 NOT_RUN이다. 파일럿 실측(활동·대기·로그인·기록·잠금·부하 간섭)을 반영하여 일정을 갱신하고, 기존 24시간/10명/정식 관문 기준은 유지한다.

| 차례 | 하는 일 | 먼저 필요한 것 |
|---|---|---|
| 0 | J10.03 전체 회귀와 CI (`55e6c24`에서 91분 실측) | 없음 |
| 1 | J00, J01.01, J01.03, J02 공개 웹, J08.04 | 배포, ChatGPT |
| 2 | J01.05, J01.06, J08.06, J08.03, J05.01~03, J03 보고서 6개 | AIO와 PoC APAC 로그인 |
| 3 | J04, J05.04~07, J06 | 쓰기 승인과 설정 변경, 화면에서 바꿀 대상 |
| 4 | J07 | Windows 로그인 |
| 5 | J08.01~02, J01.08, J08.05 | 팀 구성원 |
| 6 | J09.03~06 | 조용한 시간, 복원 승인 |
| 7 | J09.07, J09.08, J09.02 | 5명과 10명, Windows 세션, 분리된 후보 3곳 |
| 8 | J10.01, J10.02, J10.04 | 위의 결과 |

`schedule`이 의존 관계와 잠금으로 순서와 가장 긴 줄기를 계산한다. 지금은 **모형**이다. 실측은 AI 호출 한 번에 약 4.5초(2026-12-21, 13~16회에 60~65초)와 회귀 시간뿐이고 사람, 보고서 작성, 제품 응답 시간은 가정이다. 로그인 대기, 결함 수정, 수정 뒤의 새 전체 확인은 들어 있지 않다. 단계를 기록할 때마다 `time`이 실측으로 바꿔 다시 계산한다. 24시간 시험과 인원 기준은 줄이지 않는다.

## 9. 끊겼을 때

`resume`을 먼저 부른다. 기한이 지난 배정을 거두고, 결과를 모르는 쓰기, 아직 남은 물건, 원장의 이상, 바로 할 수 있는 단계를 보여 준다. 순서는 (1) 모르는 쓰기를 읽어서 확정 (2) `status --left` (3) `next`. 같은 묶음을 다시 보내면 `ALREADY_RECORDED`이므로 저장 여부가 불확실하면 그대로 다시 보낸다. `verify`는 사건 기록의 사슬, 표, 증거 파일의 지문을 대조한다.

## 10. 끝내기

1. `status --left`가 비어 있고 열린 쓰기, 물건, 발견 사항이 없다.
2. `export --gate FULL_USER_E2E`와 `--gate SURFACE_RECONCILIATION`이 엔지니어링 시스템 형식의 요약을 만든다. 숫자는 원장에서만 나온다. `--acted-directly --real-surface`는 실제로 그렇게 했을 때만 붙인다.
3. `tools/user_acceptance_contract.py`로 형식을 검사한다. 형식은 PASS가 아니다. 현행 프로필의 판정 규정을 적용한다. 목표 체계의 독립 판정과 다중 실행자 허용은 최종 방침 §3의 실제 구현 및 검증 이후 적용한다.
4. 발견 사항을 모두 모은 뒤 한 번에 고친다. 영향받은 셀을 확인하고, 새 후보에서 처음부터 한 번 더 전체를 확인한다.

## 11. 계획을 바꿀 때

`check`가 거부하면 이유가 그대로 나온다. 새 도구, 작업, 스키마 값, 포털 화면과 버튼, 운영 명령, 설정 키, 관문 문구는 확인 항목에 연결해야 하고, 바뀐 문구와 스키마는 다시 읽은 뒤 `accept <ID>`로 하나씩 인정한다. `write`는 바뀐 것을 대신 인정하지 않는다. 진행 중인 실행의 계획은 바꾸지 않는다.
