# DataRelay Reach — Full User E2E integrated user-journey runbook
개정 2026-12-25 KST. Source audit basis: Draft #130 통합 branch의 dev-dratlas 원격 추적 55e6c24e47e684512844f523622234ae9b19504c. 최신 배포 상태는 실행 직전 확인; 기존 roadmap에는 dev 81cf78e가 기록됨. 이 문서/검증기는 테스트 계획이며, 실제 설치본 결과가 아니다.

## 1. 목적과 완료 기준

Reach는 AI가 기존 앱에 접속해 실제 업무를 완수하도록 하는 application access 제품이다. Browser, Native API, IronRDP, Portal/identity/team, evidence, 운영/복구를 한 번의 실제 사용자 동선에서 검증한다.

**사용 사례 테스트가 주 테스트 단위**다. 예: 로그인 하나를 테스트하고 끝내는 것이 아니라, 신규 사용자가 자신의 앱을 등록하고 ChatGPT/Claude를 연결하고 데이터를 조사해 결과물을 생성하며 필요 시 승인된 효과를 실행하고 정상적으로 종료하는 전체 작업을 완료한다. 모든 개별 도구·권한·오류·내부 구현 검사는 이 사용 사례의 세부 assertion 또는 별도 기술 검증으로 연결된다.

기존 [FULL_USER_E2E](FULL_USER_E2E.md)의 U01–U19, [SURFACE_RECONCILIATION](SURFACE_RECONCILIATION.md)의 S01–S15, [TEST_PLAN](TEST_PLAN.md), [PRODUCT_SPEC](PRODUCT_SPEC.md), [ROADMAP](ROADMAP.md), [A4 requests](A4_E2E_REQUESTS.md)의 원래 범위·품질·실제 사용자 자격은 보존한다. 본 문서는 추가적인 controller scheduling/traceability 계약이며 formal acceptance validator를 대체하지 않는다.
- Stage A: Docs와 DP의 실제 세 보고 요청을 ChatGPT와 Claude 각각 실행(6개 전체 결과). Stage B: 일반 authorized writes, C: 복잡한 실제 UI. Stage A 혼자 release PASS 불가.
- G1 ATH와 G2 SOC P0를 최우선, G4/5 통합/운영 검증. G3 native configuration automation은 현재 roadmap에서 보류; 기존 frozen 66+5 계약 및 mandatory Browser-first 사용 사례를 삭제하지 말되 G3 보류를 임의 해제하지 않는다.
- Event search F-07은 owner 결정 대기. 현재 실제 공개 catalog/지원 여부 대조, 승인이나 공개 capability 없이 Native 실행 금지. 일반 UI의 합법적인 검색은 별도 user journey. SOC Summary/Verdict/Key Findings가 실제 지원되지 않으면 gap; comment/tag로 native verdict PASS 금지. DP 권한이 Root 전용이면 제품의 권한을 그대로 따르며 우회하지 않는다.
- 실제 public MCP/Portal/Browser/Native RDP와 actual client, 승인 fixture, independent native oracle. Browser UI 절차를 Native API로 대체해서는 안 된다. Fixture/CI/소스 관찰은 L0/L1/L2, 실제 site/client는 L3. 각 근거 분리.
- 모든 mandatory scenario/real effect/public surface coverage 100%, unresolved blocker zero, actual cleanup. 기존 same-exact-candidate Surface Reconciliation 및 Full User E2E, 영향 확인 후 새 완전 확인 run. Reach의 현재 release 규약을 유지하며 다른 제품의 두 번 규칙을 끌어오지 않는다.

## 2. 실제 사용 사례 산출물

[55-step matrix](REACH_USER_JOURNEY_MATRIX.md) 및 `docs/reach-user-journey-plan.json`에서 모든 step의 persona/authorized fixture, 목표/동선, 실제 결과/negative/cleanup, 기존 gate ID를 확인한다.
- 55개 job step(미래/보류 및 기술 보조 포함), 212개 명시적 원본 gate/requirement ID.
- 41개 서로 다른 tool 이름(38 frozen + 3 Work extension), 14개 source-defined profile(12 frozen + 2 derived), 361개 profile×tool entry. 실제 runtime tools/list/engine visibility/role을 다시 대조한다. 361번 동일 작업을 반복하라는 뜻은 아니며 별도 profile에서 schema/visibility/refusal이 다른 경우만 별도 증거.
- 66 frozen Native descriptors, 16 selected Work operations, 15 typed object change actions. 66개를 현재 공개 writable API 66개로 해석하지 않는다. Actual role/build/tenant/enablement 및 current supported surface를 검사.
- TEST_PLAN 추가 exact table ID 147개도 별도 technical/historical index. 이전 fixture PASS를 그대로 가져오지 않고 canonical affected/full suite로 확인.
- Static generator는 모든 original gate/requirements가 최소 한 개 이상의 실제 workflow에 연결되는지, source catalog에 새 도구/selected operation/action이 추가되거나 삭제됐는지 확인한다. 역사적 composite/subtest 제목과 긴 서술 자체는 원문에서 수행자가 그대로 검사한다.

| 미션 | 사용자 목표 / 실제 실행 사례 | 구분 |
|---|---|---|
| J00 | 설치 운영자·신규 사용자가 서비스 열기, 최초 접근 및 actual client 연결 | exact candidate와 formal surface |
| J01 | Reach portal 한 번 로그인, 여러 앱·계정 등록, AI client OAuth, target login/handback, API/Browser auth reuse, sign-out/재접속 | actual persona |
| J02 | 일반 웹 조사·등록 없는 public navigation, 업무용 form/search/filter/table/iframe/dialog, 원본 텍스트 및 파일 다운로드/업로드 | 실사용 및 권한/기능 |
| J03 | Docs 기술보고서, DP 보안사고 보고서, DP 운영현황 보고서, 멀티사이트 조사/출처·원본 캡처 전달 | 두 실제 AI client에서 각각 완전 실행 |
| J04 | Detection engineer: discovery→Saved Query→ATH→안전한 Custom Alert 실행 증거→cleanup | G1, effect별 승인 |
| J05 | SOC analyst: Case/standalone Alert 조사→원본 evidence→외부 AI 분석→지원 writeback→검증 및 보고서, 큰 Case/UNKNOWN/cross-tenant | G2, Native+Browser |
| J06 | 운영자: customer config 점검, 센서/로그/커넥터/정책 및 dashboard 관리, 승인된 reversible lab setting | Browser-first, G3 deferred |
| J07 | Windows 업무: Native login→GUI 문서/파일 실사용→IME/DPI/resolution→원본 capture→handback/close/disconnect | IronRDP-only, genuine actual clients |
| J08 | Team Admin 초대/역할/engine 설정/감사, 분리된 두 팀/사용자/동일 사용자 Work 및 여러 AI client 동시 작업 | zero cross-talk/privilege |
| J09 | 실제 1/5/10 Work/Member 부하/soak, native install/upgrade/rollback/backup/restore, supported build/failure recovery | controlled real and technical distinct |
| J10 | 원본 증거 lifecycle, 세 결과물·감사 및 cleanup, exact candidate release reconciliation | controller + actual persona |
| FUT | Gmail 테스트 메일 조사/첨부, Salesforce sandbox CRM 조사, IT ticket·asset/EDR·Docs 종합 업무, future provider/SSO/vault | 호환성 후속, 기존 owner 승인과 실제 test account 조건. 실메일 발송이나 고객 설정 변경 기본 금지 |

## 3. 테스트 환경과 역할

기존 지정 환경만 사용. 실행을 시작할 때 owner-private target/member inventory에 실제 빌드, 사이트, 계정/role, tenant, 연결 허용 scope, 승인 상태, 현재 소유자를 적는다. IP/credential/token은 Git에 넣지 않는다.
- Reach 개발 서버 dev-dratlas(현재 여러 개발 작업을 공유함). 현재 담당자의 worktree/배포 및 기존 활성 Work를 방해하지 않는다. 정식 배포 및 restart, 실제 upgrade/rollback은 별도 지시/승인된 quiet window, 경로와 절차만 사용. 새로운 VM/컨테이너/클라우드 호스트 금지. dedicated fresh-install host가 아직 배정되지 않으면 해당 검사만 BLOCKED; shared dev를 깨끗한 설치 시험이라며 purge하지 않는다.
- Stellar Docs 공식 공개 문서. 실제 로그인 필요한 경우 native human handback. 임의 계정/SSO/외부 SaaS 테스트 부하를 만들지 않는다.
- AT Secu AIO approved lab: 합법 read task, MCP-Test-A owned object에 대한 현재 승인된 특정 효과만. PoC APAC Rick Test authorized lab (현재 승인 scope 확인), salesdemo read-only fallback/동시 분리. Production/customer/다른 tenant에 변경 금지. 원본 보고서 자료 비공개 처리.
- Windows Jumphost는 현재 test로 허용된 endpoint와 disposable Windows application만, 실제 다른 사용자와 격리됨을 확인. RDP 키/계정은 human native login. Do not stop RDP sessions or touch customer apps. 다른 5/10 실제 계정/target이 준비되지 않으면 detailed missing cell 보고. Synthetic desktop worker는 실제 Windows로 계산 안 함.
- 실제 ChatGPT/Claude 연결, 실제 external LLM gate의 승인된 local LLM이 있는 경우 해당 runtime/모델 기록. 신규 외부 모델·credentials/SDK 설치를 권한 없이 도입하지 않는다.
- Team admin/member/other-team admin, invited member, multi-member 10개, same member Work 2/5/10, browser sign-in 30 fixture, bound actual distinct account 필요. 초기 server operator는 approved bootstrap만. 다른 사용자가 개인 credential을 보내도록 요구하지 않고 native private form에서 본인이 입력한다.
- Portal 실제 사용자 동선: /reach 및 /reach/docs 공개, member sign-in, Overview, Applications/target, AI clients, Sessions, Evidence/files, Workspace status(/administration alias), Sign-ins, Team (role-limited), native viewer. 현재 route 구현과 earlier nine-screen proposal을 대조, 실제 공개 reverse-proxy가 404라면 실제 surface FAIL. UI에 없는 기능을 raw POST로 대신하지 않는다. Forbidden admin direct URL/POST는 승인된 fixture에서 negative 권한 확인만; 실제 user mutation은 공개 UI를 사용.

## 4. 실행 순서와 효율화

1. F0 feature complete 및 current integrated candidate를 고정한 다음 Q1/Q2. 새 후보가 연속 수정되는 동안 같은 전수 actual run을 반복하지 않는다. 실제 deployed SHA, immutable build and worker manifest, contract digest, support matrix, exact profiles, current clients/target versions를 확인한다. Source checkout과 설치된 build를 혼동하지 않는다.
2. J00/J01 첫 사용 및 필요한 로그인 먼저. 회원별 Portal session, grant, Work, site auth, native RDP는 별도 ID로 묶고 가능한 authorized saved login 재사용. 로그인은 필요한 경우 한 번에 요청. Scope fixture proof/tenant readback 저장. 로그인 대기 시 독립 Docs/공개/technical/문서 작업 진행.
3. J02/J03 실제 두 client의 frozen Docs/DP 업무를 각각 수행. 동일 client, exact candidate/run, role/site/account/tenant/version/time/filter/source state/screenshot/actual action이 일치하는 proof만 여러 gate에 링크. E2E-02 Browser와 J05 Native가 같은 Case를 읽더라도 Browser 행동을 Native proof로 대체하지 않음. 작업을 "메뉴 열기 PASS"에서 끝내지 않고 report 원본 embedded hashes와 render 확인까지.
4. J04/J05 승인된 test tenant의 적합한 separate owned fixtures로 기능별 업무 전체를 진행. PH/DNS/target login은 별도 준비. AIO/PoC scope 다르면 별도 proof, root-only target contract 보존. ATH Run Now는 effect, comment create는 외부 write; 독립 승인 없이 실행 금지. 한 번 보내고 UNKNOWN이면 durable plan/request ID 복원과 readback만; 무조건 재시도 금지.
5. J06 scope B/C 및 G3 분리, J07 Windows와 J08 team/work isolation. 다른 Work·member·site·object가 실제 격리되었다는 전제에서만 parallel. 동일 target account upstream tenant 저장소 공유 등 불명확하면 해당 독립성 검사 자체를 먼저 수행하고 안전한 형태로만 병행. 다른 역할이나 Work의 실패를 해당 작업의 증거로 기록. Site logout은 named Work vs explicit all_work_sessions와 portal sign-out/grant revoke/team remove를 구분.
6. J09 perf/fault/upgrade: 1/5/10 distinct invited members & separately 2/5/10 Works of one member, also actual Windows capacity. Existing ARCH-10-MIXED uses approved three stage origins, one Web + one IronRDP allocation/member, max_workers 2/10/20, independent quiet candidates on same SHA, actual 24-hour matrix. Existing fixture driver is measurement/support only, not human-equivalent gate substitution. Maintain 24h and prescribed rounds exactly; don't extrapolate 10 from five or logical jobs. Start long measured workload once confirmed stable; overlap only work on independent resources/candidates not sharing benchmark/state. If only one approved service is available, serialize conflict windows and document actual critical path; no new hosts or reduction of target thresholds.
7. J10 progress/evidence/cleanup and separately authoritative Surface Reconciliation & Full User E2E. Complete every runnable missing step, freeze findings, targeted corrections followed by fresh complete confirmation on exact candidate, not endless whole retest per minor source edit.

## 5. Proof/negative/actual performance

Gate result is not granted by a tool name, screenshot or history label. Actor records original task prompt, real action/tool/schema/args redacted, actual response/outcome, native target state readback, resulting artifact SHA and scope, required cleanup, platform/role/account/build and verified tenant. Use explicit Work for every scoped call. MCP tools/list discovery, capability coverage, real same-role actual UI baseline, independent Browser/UI vs Native same semantic results and distinct evidence, real rendered reports. Source/metadata/plan digest must bind exact selected target, not AI interpretation.
- Each actual required client independently uses public tools. Sources and artifact hashes should match where same actual scope/time; different client file-size limits are real classified issues, not excuses to crop/alter evidence. No masking/overlay or synthesized screenshot, no authentication-only captures/credentials. Ordinary mixed pages preserve native fidelity while AI textual observations don't leak credential fields.
- Every actual UI navigation has positive readback, error recovery, invalid/cancel/empty/stale/foreign/unsupported test as appropriate. Browser read-only timeout should not close unrelated work; dispatched uncertain effect never repeated blindly. Slow page and stale reference not equivalent to permission failure. Log false success, wrong scope and replay as 0 allowed.
- Native structured reads: cursor/offset/known total/completeness, exact target/field/version, source references and dedup plus invalid enum/truncated/large Case. Native write: before/plan/exact effect/after/reconcile, no arbitrarily guessed raw HTTP, no write on candidate-only approved-read builds. Test unknown build/drift and authorized approval/revocation. 39-Alert real Case if available; same candidate CALL-02 fixture budgets remain separate. Actual 401/403 and unsupported/version/feature limits distinguished.
- Measurements: existing TEST_PLAN targets including ARCH-01 p50 <=500ms fixture, ARCH-02 p95 <=3x matched baseline, ARCH-03 <=50ms outside settle, ARCH-04 CPU reduction, ARCH-05/06 jitter, ARCH-08 accuracy >=99%/false success/uncertain replay/cross-user mixing zero, ARCH-09 unaffected/recovery <=10s, ARCH-10 confirmed 24h no leak/abnormal session end, actual throughput/latency resource & capture hashes. First attempt >=95% over >=20 is preexisting proposed/calibration threshold, eventual success/accuracy and required witnesses 100% fixed according to TEST_PLAN. Do not invent new SLO or loosen thresholds. Preserve ≥20/≥24 input matrix, five fault classes×200 and ≥1000/48-way API technical tests. Do not subject unapproved real systems to automated stress or faults.
- Estimate time from actual stage metrics, not number of features. 24h soak is minimum specified matrix duration, independent earlier actual client time, setup/login/approvals and remediation unknown until pilot. Record per step active time, human wait, upstream wait, shared resource lock, artifact delivery/review, cleanup, test harness time. Assign independent read/role/target lanes only after isolation proof. If ten approved members or Windows targets unavailable, record actual missing evidence rather than create new VM or replace with one user.
- Test run never stops because estimate expired. For a long run persist run ID, frozen source/contract/team/target map, action/receipt ID, actual job IDs, last safe step, pending cells and next action. Check every 10 minutes internally with durable ledger not repeatedly log into actual site. Existing one-writer per run/candidate; a disconnected AI chat can resume its own grant/Work where supported or claim actual closed and reauthenticate only through native flow. Do not replay unknown write.

## 6. Controller tooling and durable record

At the new documentation worktree:
~~~sh
python3 -B tools/reach_user_journey_plan.py check
~~~
For deliberate contract update: reread original and source, resolve any new ID/tool coverage, adjust JOURNEYS and routes, run write and check, review diffs. Do not regenerate or overwrite a live run contract mid-run.

Create private mode-0700 directory per run outside repository; keep raw screenshots/files/identity sensitive data in authorized private storage, redacted evidence references in ledger. `reach-user-journey-plan.json` has exact source digests, original gate IDs and all 55 action plans; copy/freeze it and record its SHA-256. Copy the generated `docs/reach-user-journey-progress-template.json` into RUN as an initial NOT_RUN checkpoint; set actual RUN/candidate/build and expand each planning cell into actual required sub-assertions. Also initialize the canonical Engineering System per-gate evidence ledger. Supplemental checkpoint structure (no credentials, no invented PASS):
~~~text
RUN_ID | candidate_head | deployed_build | contract_sha256 | plan_sha256
step_id | original_gate_id | assertion_id | client/version | member/team/role
site/account_alias | tenant | target_build | work_id | grant_scope | engine
start_utc | end_utc | actual_user_request | actual_action_ref | raw_receipt_sha256
expected | observed | native_readback_ref | screenshot/artifact_sha256
status = NOT_RUN / IN_PROGRESS / FAIL / BLOCKED / PASS_L1 / PASS_L2 / PASS_L3
fault_class | cleanup | lease_owner | next_action
~~~

Maintain unique assertion×role×client×platform actual cells instead of one scalar per step. Default all NOT_RUN. One single writer/appended receipts and atomic checkpoint save; same RUN/candidate/contract/state for duplicate-proof reuse, each assertion recorded individually. Secret-bearing originals not output in agent chat. Failed/UNKNOWN effect is never changed into PASS by newer arbitrary attempt; preserve attempts/finding and only documented correction/targeted rerun plus fresh full confirmation. Any time/session interruption stays IN_PROGRESS, legitimate environment or approval/tool/target unavailable can be BLOCKED after exact actual attempted step + error + affected scope + alternatives, not an invented NOT_APPLICABLE. Continue all independent ready tasks.
The current generator is deliberately static; it cannot autonomously touch targets or grant PASS. Actual formal evidence continues through `tools/user_acceptance_contract.py`, `schemas/user-acceptance-evidence.schema.json`, and current Engineering release/user-acceptance policy. Full gate and surface gate results distinct, actual operator/acting persona and auditor assigned according to execution profile/current owner instruction. No separate product service or permission change.

## 7. Next executor (Claude or ChatGPT)

Read AGENTS.md, .engineering/project.yaml, .engineering/release.yaml, canonical Full User and Surface contracts, this entire runbook, matrix, ROADMAP current status and TEST_PLAN relevant requirement before executing. Compare fresh exact integrated HEAD and live deployed version; use actual supported tool catalog through normal client. Do not treat 55e6c24 or 81cf78e evidence as final candidate PASS without fresh same-candidate witness.
Perform static coverage and pilot with current authorized fixtures. First prioritize Work isolation and login stability, actual read-only six report/client combinations and large SOC read. Prepare independent approved test objects and approvals together for ATH and supported writeback, portal/team and RDP. Reconcile actual scope of all 55 steps, including conditional/deferred IDs; no deletion of original requirement or ad hoc substitute. Continue approved work autonomously to completion; only request genuinely needed Native Login or test authority, fresh dedicated native host/ten member capacity if currently unavailable, controlled event/write/restore/load decisions.
Report exact candidate, scope, all per-cell counts, observed elapsed & remaining estimate, top actual blockers, evidence, cleanup, product defect reproduction and separate canonical qualification status; never assert Full E2E completed merely because static coverage passes. No main merge, release, production changes from this task.
