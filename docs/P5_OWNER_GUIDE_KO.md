# ISOC 실제 검증 가이드 — ChatGPT / Claude (P5, 2026-12-06)

> **2026-12-06 사용자 지시(D19-09):** 일반 인증 후 업무 화면의 검색어, 날짜, 선택값, 체크박스, 페이지 번호, 그래프 등은 실제 화면과 일치해야 합니다. 제품 임의 마스킹·민감도 분류·추가 업무 승인 정책은 제품 요구사항이 아닙니다. 인증 전용 비밀정보 제외, 세션 격리 및 기존 서비스/플랫폼 권한 경계는 유지합니다. 핑크색 일반 UI 가림, 그래프 잘림, 잘못된 배치는 FAIL입니다. 원본 해시 일치만으로 보고서 품질 PASS를 선언하지 않습니다.

대상: dev 서비스 `https://dp.isoc.ooo/mcp` (운영 아님). 이 가이드로 실제 계정과 실제 클라이언트에서 한 번씩 확인합니다. 새 기능이나 절차를 더하지 않았고 기존 로드맵(P5, UB11~UB15, FT5)의 검증 순서만 정리했습니다. 기준 문서는 `docs/P5_ACCEPTANCE.md`와 `docs/CLIENT_FILE_CHECK.md`입니다.

## 0. 시작 전에 준비할 것

대표님:
- Stellar Cyber DP 계정(MFA 포함). 승인된 DP 주소는 `remote.isoc.ooo:6002`.
- GitHub 계정(필요하면 2단계 인증 포함)과 Azure Portal의 Microsoft Entra ID 계정(MFA 포함). 두 앱은 첫 연결에서 직접 주소를 입력하거나 연결한 뒤 사이트 추가로 넣을 수 있습니다. Azure Portal이 Microsoft 로그인 화면으로 넘어가는 실제 SSO 경로가 이 검증의 SSO 대상입니다.
- PPTX 또는 DOCX 템플릿 1개, 내려받을 실제 파일이 있는 앱 1개, 올려도 되는 테스트용 업로드 위치.
- 회원 ID와 초대코드. 초대코드는 채팅에 붙여넣지 마세요. 새로 받으려면 저에게 말씀해 주세요(회전 후 전달합니다).

운영자(저): 이번 대상에는 서비스 설정 변경도 재시작도 필요 없습니다. 첫 연결과 `site_add`는 같은 검증을 씁니다. 대표님이 입력한 HTTPS 주소를 공개 CA 인증서와 주소 정책으로 검증하며 운영자 목록(`genericTargets`)에 미리 등록하지 않아도 됩니다. Stellar는 승인된 DP 주소로 연결하고, GitHub와 Azure Portal은 첫 연결 화면의 "Web application HTTPS origin" 칸이나 `site_add`로 넣습니다. 실제 서비스 정책에 GitHub, Azure Portal, login.microsoftonline.com 주소를 넣어 통과하는 것을 확인했습니다(2026-12-06). IdP, CDN, API 도메인은 등록하지 않습니다.

## 1. MCP 연결 방법

공통: URL은 `https://dp.isoc.ooo/mcp`, 인증은 OAuth(자동 감지). 메뉴 이름은 앱 업데이트로 바뀔 수 있습니다.

Claude (웹/데스크톱): Customize > Connectors(또는 Settings > Connectors) > Add > Add custom connector. 이름 `ISOC`, URL 입력 > Continue > 인증 설정은 자동 감지된 그대로 > Add. 목록에서 ISOC의 Connect를 누릅니다. 새 대화에서 + 메뉴로 ISOC를 켭니다. Claude가 처음 도구를 쓸 때 허용 여부를 물으면 허용합니다. 참고: Claude의 커스텀 커넥터는 파일 전송 베타를 쓰지 못한다고 안내되어 있어, 파일 단계(S6, S7)는 ISOC의 청크 도구로만 진행됩니다. 그 결과를 있는 그대로 기록합니다.

ChatGPT (웹): Settings > Apps(또는 Connectors) > Advanced에서 Developer mode를 켭니다. 그다음 Create(또는 plus > Add custom MCP server)로 이름 `ISOC`, URL, 인증 OAuth를 입력합니다. 대화창 + 메뉴의 Developer mode에서 ISOC를 선택합니다. 요금제에 따라 쓰기 도구가 막히면 막힌 단계에서 멈추고 BLOCKED로 기록하세요.

## 2. 로그인 방법

처음 한 번(사이트마다 반복):
1. 연결을 누르면 브라우저 창이 열리고 "team sign-in page"가 보입니다. 회원 ID와 초대코드를 입력합니다. 비밀번호는 여기에 입력하지 않습니다.
2. 처음 연결은 둘 중 하나를 입력합니다. Stellar는 DP 주소 `remote.isoc.ooo:6002`와 DP 계정명을 입력하고 Save. 일반 웹사이트(GitHub, Azure Portal 등)는 "Web application HTTPS origin" 칸에 경로 없이 origin만 입력하고(`https://github.com`, `https://portal.azure.com`) Save web application. 어느 쪽도 서비스 설정 변경은 필요 없습니다. 이후 앱은 사이트 추가로 넣습니다.
3. 승인 화면에서 Continue.
4. 같은 탭에 나타나는 로그인 화면에서 본인이 직접 로그인합니다. 칸을 클릭한 뒤 입력하고 Enter 또는 Next, 비밀번호, MFA, SSO의 외부 로그인 화면(리다이렉트나 팝업 포함)까지 이 화면에서 끝냅니다. AI는 이 화면을 보지 못합니다.
5. 앱의 첫 화면이 보이면 Return control을 누릅니다. "Sign-in complete"가 나오고 클라이언트로 돌아옵니다. 이 시점부터 AI만 그 브라우저를 조작합니다.

사이트 추가(두 번째, 세 번째 앱): AI에게 "사이트를 추가해 줘"라고 하면 링크가 나옵니다. 링크를 열면 "App HTTPS origin" 입력란이 나옵니다. 여기에 직접 주소를 입력합니다(GitHub는 `https://github.com`, Azure Portal은 `https://portal.azure.com`). 경로나 쿼리 없이 origin만 입력하고, 확인 화면에서 주소가 맞는지만 보고 Confirm and open sign-in을 누른 뒤 위 4~5를 반복합니다. 링크는 한 번만, 짧은 시간만 유효합니다.

## 3. 대화 시작 시 한 번 붙여넣을 공통 지시

```
ISOC 커넥터의 도구만 사용해 아래 검증을 한 단계씩 진행해 줘. 각 단계 끝에 (1) 호출한 도구 이름, (2) 반환된 status 값, (3) 오류가 있으면 원문 그대로, (4) 걸린 시간, (5) 요청한 해시와 크기를 표로 보고해. 도구가 반환하지 않은 값은 추측하지 말고 "없음"이라고 적어. 비밀번호, 인증 코드, 토큰은 절대 대화에 쓰지 마. 한 단계가 실패하면 원인을 추측해서 우회하지 말고 거기서 멈추고 마지막 성공 단계와 정확한 응답을 알려 줘.
```

## 4. 단계별 검증 프롬프트

각 단계는 같은 클라이언트의 같은 대화에서 이어서 진행합니다. 결과가 PASS인지는 괄호의 기준으로 판단합니다.

S0 연결 확인
```
ISOC 커넥터가 제공하는 도구 이름을 모두 나열해 줘.
```
(site_list, site_add, site_close, auth_status, authenticate, logout, browser_* 도구, artifact_list, artifact_fetch, artifact_view, file_put이 보이면 PASS. 로그인 화면이 열리지 않으면 정확한 오류와 시각을 알려 주세요.)

S1 로그인 직후 상태
```
auth_status와 site_list를 호출하고 결과를 그대로 보여 줘.
```
(로그인한 사이트 state가 ready. 비밀번호를 다시 묻지 않았으면 PASS.)

S2 Stellar 화면 읽기
```
Stellar Dashboard를 열고 화면의 위젯 제목과 보이는 숫자를 읽어 줘. 그다음 Alerts, Alert 상세, Cases, Case 상세, Sensors와 사이드바의 나머지 최상위 메뉴를 하나씩 열어서 각각 페이지 제목과 핵심 값 한두 개를 읽고, 열리지 않거나 로딩이 끝나지 않는 메뉴는 그대로 알려 줘.
```
(화면이 실제 데이터와 같으면 PASS. 로딩이 끝나지 않거나 5xx 응답이면 응답 코드를 같이 기록. Cloudflare 522 같은 업스트림 오류는 UPSTREAM으로 따로 적습니다.)

S3 원본 캡처 3종
```
현재 화면을 browser_capture로 fhd, qhd, uhd 각각 캡처해 줘. 각각의 artifact id, 실제 가로x세로 픽셀, 바이트 수, SHA-256, 소요 시간을 표로 보여 줘.
```
(픽셀이 프리셋과 맞고 해시가 보고되면 PASS.)

S4 원본 바이트 전달
```
uhd 캡처 원본을 artifact_fetch로 순서대로 가져와 코드 실행 환경의 파일로 저장해 줘. 처음에는 limit을 8192로 시작하고, 잘 되면 키워도 돼. 각 청크의 chunk_sha256을 검증하고, 마지막에 파일 크기와 전체 SHA-256을 서비스가 보고한 값과 비교해 줘. base64는 직접 타이핑하거나 요약하지 말고 도구 결과를 그대로 환경에 넘겨. 어디까지 성공했는지(최대 성공 limit, 청크 수, 시간)도 알려 줘.
```
(전체 해시가 같으면 PASS. 응답이 환경에 도달하지 않거나 잘리면 최대 성공 크기와 오류 원문을 적고 BLOCKED. 미리보기만 보이거나 수동 base64만 가능하면 미완료로 기록.)

S5 PPTX/DOCX에 원본 삽입
```
방금 받은 uhd 원본 PNG를 내가 올린 템플릿에 넣어서 PPTX(또는 DOCX)를 만들어 줘. 만든 파일 안의 media 항목에서 PNG를 꺼내 SHA-256을 계산하고 캡처 원본의 해시와 비교해 줘. 문서 생성 과정에서 이미지가 다시 인코딩됐는지도 알려 줘.
```
(두 해시가 같으면 PASS. 다르면 둘 다 기록하고 FAIL이 아니라 "생성기가 재인코딩"으로 기록.)

S6 파일 내려받기 (FT5)
```
[앱 이름]에서 [파일 이름 또는 메뉴 경로]의 내보내기/다운로드를 실행해 줘. 끝나면 artifact_list로 항목을 확인하고, 해당 파일의 이름, MIME, 바이트 수, SHA-256을 알려 줘. 그다음 artifact_fetch로 전체를 환경에 저장해서 해시가 같은지 확인해 줘.
```
(앱이 제공하는 해시나 다른 경로로 확인한 해시와 같으면 PASS.)

S7 파일 올리기 (FT5)
```
방금 만든 파일을 계산한 SHA-256과 크기와 함께 file_put으로 512 KiB 이하 청크씩 올려 줘(upload_id는 새 UUID). 그 파일 id로 [앱 이름]의 [업로드 위치]에 browser_act_ref upload로 첨부하고 앱이 받았는지 화면에서 확인해 줘. 앱이 다시 내려받기를 제공하면 받아서 해시를 비교해 줘.
```
(앱이 수락하고 가능하면 해시가 같으면 PASS.)

S8 사이트 추가와 SSO
```
사이트를 하나 추가해 줘. 나온 링크를 알려 주면 내가 열어서 로그인할게. 내가 Return control을 누르면 site_list로 상태가 ready인지 확인해 줘.
```
(앱 주소만 확인하고 외부 IdP, 팝업, MFA를 지나 앱으로 돌아와 ready가 되면 PASS. GitHub와 Azure Portal 두 번 반복. Azure Portal은 Microsoft Entra ID 로그인과 MFA를 거쳐 포털 첫 화면이 보이면 PASS. 이 단계에서 IdP 도메인을 등록하라는 요구가 나오면 결함입니다.)

S9 사이트 간 사용
```
site_list의 사이트 A에서 [값 또는 문서]를 읽고, 사이트 B에서 [작업]을 해 줘. 각 호출에 어떤 site_id와 page_id를 썼는지 보여 줘.
```
(결과가 맞는 사이트에서 나오고 다시 로그인하지 않으면 PASS.)

S10 재연결 지속성
먼저 다음을 요청하고
```
지금 사이트 상태와 열린 페이지를 site_list로 보여 줘.
```
클라이언트에서 ISOC 커넥터를 끊었다가 다시 연결(Reconnect)하고 10~15분 이상 도구를 계속 쓴 뒤
```
site_list와 auth_status를 다시 호출하고, 앱 화면 하나를 읽어 줘.
```
(DP나 앱 로그인을 다시 요구하지 않으면 PASS. 다시 로그인이 필요했다면 그 시각과 화면을 기록하세요. 서버 로그와 대조합니다.)

S11 종료와 사이트별 재로그인
```
사이트 B만 logout 해 줘. 그다음 site_list에서 A와 B의 상태를 보여 주고, A에서는 계속 작업이 되는지 확인해 줘.
```
(B만 closed 상태, A는 정상이면 PASS.) 이어서
```
B를 다시 로그인할 수 있게 authenticate를 site_id와 signed_out true로 호출해 줘.
```
(새 로그인 링크가 나오고 로그인 후 ready가 되면 PASS. 앱이 스스로 세션 만료를 보여 주는 경우도 한 번 확인해 보세요. 앱 만료는 앱마다 달라 PASS 기준은 "해당 사이트만 다시 로그인".)

S12 마무리
```
지금까지 모든 단계를 표 하나로 정리해 줘. 열은 단계, 호출한 도구, status, 걸린 시간, 해시/크기, 오류 원문이야. 실행하지 않은 단계는 NOT RUN으로 적어.
```

## 5. 결과를 저에게 주는 방법

클라이언트별로(ChatGPT, Claude) S12 표와 아래 항목을 그대로 전달해 주세요. 요약하거나 해석하지 않은 원문이 가장 정확합니다.
- 클라이언트와 요금제, 화면(웹/데스크톱), 날짜와 시각.
- 단계별 결과: PASS, FAIL, BLOCKED(클라이언트나 앱이 막음), UPSTREAM(앱이나 네트워크 오류), NOT RUN.
- 오류가 난 단계는 화면 캡처 또는 오류 문장 전체와 대략의 시각(서버 로그 대조용).
- 비밀번호, 초대코드, 토큰은 보내지 마세요.

## 6. 결함이 나오면

저는 서버 로그(이유 코드만)와 증거로 원인을 가리고, 기존 로드맵 안에서 고친 뒤 실패한 단계와 그 영향 범위를 다시 검증합니다. 새 요구사항이나 승인 절차는 추가하지 않습니다. 대상 앱이나 네트워크가 원인이면 UPSTREAM으로 기록하고 제품 PASS나 FAIL로 세지 않습니다.

## 7. 알려진 한계

- `showOpenFilePicker`, `showSaveFilePicker`, 폴더(디렉터리) 업로드는 현재 지원하지 않으며 후속 로드맵입니다. 실제 앱에서 이 때문에 막히는 경우에만 해당 앱, 컨트롤, 결과를 적어 주세요.
- 개인 인증서 앱의 인증서 고정 확인은 Chromium 연결과 같은 연결에서 하는 검증이 아닙니다(공개 CA 인증서 앱은 Chromium 검증을 그대로 씁니다).
- 실제 사용자 10명 동시 검증(P3 실측)은 별도 일정이 필요합니다.
- 첫 연결(primary)은 DP 주소로 시작하거나 사용자가 직접 입력한 HTTPS 웹사이트 주소로 시작할 수 있습니다(운영자 목록 등록과 재시작 불필요). 첫 연결과 사이트 추가는 같은 검증을 씁니다. 개인 인증서 앱만 운영자가 핀을 미리 승인해야 하고, 운영자 설정에 `dp.allowHosts`가 있으면 두 입력 모두 그 호스트만 받습니다.
