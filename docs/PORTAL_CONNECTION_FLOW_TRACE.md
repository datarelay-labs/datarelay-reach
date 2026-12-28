# Portal connection flow trace

> Sign-in and Administration changed on 2026-12-27: accounts have a password, invitation codes are gone, and Administration works. [ADMINISTRATION.md](ADMINISTRATION.md) is current where this page differs.

Reach AUTHREC · source snapshot `1936fa8bef80d91ccb71a8a4245ae2de546e712d` · 2026-12-21

Static reading only. No live session, provider behavior, bundled asset parity or test result is certified here. The owner goal is a common start → authenticate → check → reconnect/disconnect experience with separate credentials. See the handoff and Portal baseline at `cf1de599`, especially screens 03, 07 and 08. The earlier recon describes other tips. This trace follows the assigned tip.

**Reading key.** Paths below expand from `poc/reach-core/`. G = `crates/reach-gateway/src`, C = `crates/reach-core/src`, L = `crates/reach-lease/src`, U = `portal-ui/src`, B = `../browser`. Short file references expand as follows.

| Reference | File |
|---|---|
| Console, Portal, Model | G/member/console.rs, G/member/console/portal.rs, G/member/console/model.rs |
| Runtime, Workers | C/runtime/portal.rs, C/workers.rs |
| Apps, Activity, Status | U/pages/applications.tsx, U/pages/activity.tsx, U/ui/status.ts |
| Login, Desktop | G/desktop_login.rs, C/desktop.rs |
| OAuth, Consent, Routes | G/oauth/provider.rs, G/oauth/provider/browser.rs, G/oauth/provider/routes.rs |

HTTP paths starting with `M/` expand under `/native-login/member/`. Tables report **FACT** from handlers and the mounted UI. Columns headed **Gap** or **Mapping** are **INFERENCE** against the owner goal. Proposed uppercase categories are absent from today's wire contract. “Connected” always needs a scope and a stated kind of evidence.

## A. Reach membership and session

C/lib.rs:221,478–507 wires MemberAuth, Workers, the site registry, desktop login, browser consent, sealed grants and MemberPortal. Console:222–246 and Portal:135–152 register the routes. Model:521–550 and U/main.tsx:118–151 supply server HTML plus a schema-validated island. Invalid JSON/schema leaves fallback HTML. Hidden continuation values and pending viewer links stay outside JSON. Fallback and mounted wording differ.

| Step and visible result | Request → handler → state | Gap |
|---|---|---|
| Open Reach. Team sign-in shows gateway, Member and Invitation code. AuthLayout warns against DP passwords. | GET M/ → Console:531–558 → Portal:274–285 → G/member.rs:214–270. Missing session renders Model:361–371, U/main.tsx:56–70. | Same page after expiry and on first visit. |
| Submit. Success redirects to Applications, an allowed desktop path or OAuth resume. | POST M/session, member + code and optional validated continuation → Console:675–727 → G/member.rs:137–207. Same-origin, roster, invitation digest comparison, failure counters, console limit, random cookie with server-side digest. | Invitation is a roster credential. No account creation or target proof occurs. |
| Failure shows “Check your member name and invitation code.”, “Too many attempts. Wait before trying again.” or “The member service is unavailable.” plus return link. | Console:690–727 maps denial, rate limit and unavailable to 403/429/503. Malformed requests can return a bare HTTP reason. G/member.rs:37–45,145–195 defaults to five failures, 60 s lockout, four consoles per member. | Until `81cf78e`: no distinction between console capacity and failed attempts. Since 2026-12-24 there is no console limit and every reason has its own text; see DECISIONS, "Who is signed in where". |
| Continue working. Previously drawn content can remain visible. | G/member.rs:37–45,254–270,412–420 sets Secure, HttpOnly, Strict, path /, 24 h idle default. Renew extends expiry and reissues cookie. Identify alone does not. Expired entries are pruned on lookup. | No global countdown or expiry overlay. Idle expiry does not invoke explicit logout cleanup. |
| Next navigation/action after expiry varies. | GET M/ shows login. GET M/portal/{page} or POST M/portal → Portal:637–653,938–951,250–272, 401 “Session expired. Sign in again.” + Return to Reach. POST M/sites → Console:1068–1080,408–414, plain “Unauthorized”. GET M/pending → Console:643–656, G/member/pending.js:1–6 silently stops on 401/403. | The old tab can show actionable controls with no active session. No automatic replay or common return-to-Work step. |
| Sign out → login. | U/main.tsx:97, Model:389 → POST M/logout → Console:729–751,209–216 → G/member.rs:272–299 → Workers:2327–2376 and Login:223–227. | Member-wide effects below. Already expired cookie can be cleared without finding a member to revoke. |

## B. Registered Browser application

| Step and screen | Request → handler → state | Gap |
|---|---|---|
| Applications → Register applications → Add web application, Add DP or Add sites. | Apps:267,300–311, Model:415–457 → POST M/target with genericOrigin or address + account, or M/batch with origins + dp → Console:960–1066,897–912 → G/sites.rs:184–247,269–278. Reserve, prepare destinations, recheck member, persist member-owned UUID registrations, redirect home. | Registration establishes a destination. “Test destination” only checks the network (Console:1122–1165). |
| Choose app. Detail shows alias, origin, kind, engines and requested account when present. | GET M/ → Console:552–569,779–852 → Workers:2406–2433,3096–3126 → Model:458–519 → Apps:18–51,150–230,315–337. Selection uses ?app= and site UUID. | List shows name and kind, so equal aliases can look identical before opening detail. |
| Start sign-in, Sign in again or Redo sign-in opens a tab. | Apps:161–188, Model:95–99,488–503 → POST M/sites, action=login + site_id → Console:1068–1100,1135–1166 → Workers:2378–2381,768–819,844–956. Reuse ready entry, return waiting viewer, share another Work's waiting login or open/restore a worker. | “Redo” can immediately return home. It does not force fresh credentials. No Work selector. |
| Trusted viewer. Check Reach address and logo, selected tab origin, then sign in inside the remote page. | Workers:1289–1313 attaches generic owner lease → redirect GET /native-login/{uuid}/ → G/viewer/mod.rs:153–162,369–485,535–556,828–840. Tab origin header falls back to site origin. ../mcp/native_login_view.mjs:10–26,43–53,77–87 supplies brand, address warning and generic instructions. | Gateway host and displayed target origin are different checks. Neither proves which account signed in. |
| Explicit Return control. Generic success says control returned and directs the user back to AI chat. | ../mcp/native_login_view.mjs:651–662,698–723 → POST relative return → G/viewer/mod.rs:487–514 → Workers:583–611 → B/viewer_driver.mjs:301–315. Verification detailed below. | 425 disables return until ready again. Other failed returns say control could not be returned and to reconnect via assistant. An unadmitted viewer GET says the link expired or is unavailable. A running viewer can show “This sign-in session has ended” and ask for a new AI link (G/viewer/mod.rs:460–485, ../mcp/native_login_view.mjs:24–29,378,421,735). |
| Return to Applications. A visibility/focus round trip reloads when started or login_required. Reopen later using the same login form. | Apps:55–75,161–164 → GET M/ → Workers:1111–1128,1222–1287,2406–2433. Restore can supply page IDs directly, or require a viewer. | Snapshot only. Background changes, another Work or a later save can make it stale. A restored session may still say Saved sign-in. |
| Authentication → Disconnect, Registration → Delete application, Work → end app sessions. | Apps:189–229 → POST M/sites with action=disconnect/remove/close → Console:1095–1138. See impact table. | These are three different scopes from End Work. |

### What handback proves

1. B/viewer_driver.mjs:124–145,301–315 waits for queued input and a fresh callback even after a pending probe. It checks enabled, abort, tab selection, epoch and navigation, drains the viewer and requires the callback to return true for 204. Disabled/aborted gives 404, concurrent or failed completion 409. No callback would default ready, but B/browser_binding.mjs:304–308,354–356 supplies humanReady here.
2. B/playwright_session.mjs:300–323,348–360,454–505 checks HUMAN, open managed tab on the approved site, matching document origin and readyState other than loading. It revokes human input, enters VERIFYING, waits for settling, removes authentication-only tabs and rechecks. **An approved login page itself can satisfy these predicates** (inference). The non-generic branch checks authenticated, identity match, current-user read and fingerprint continuity. Registered generic Browser handback can succeed despite optional Native attach failure.
3. ../worker-host/worker_main.mjs:61–78,193–205 mediates the request. Workers:696–724,1390–1444 checks running/open, current lease, unchanged member registration and same-origin current member before and after worker return_control. Positive verdict acknowledgement is required. A returned but unapproved/unacknowledged browser retires. Workers:506–535 advances the Native epoch on human takeover and preserves restored uncertainty on handback of an existing browser.
4. **Yes, “Signed in” can precede saving and survive an incomplete save.** Workers:1425–1443 sets ready first, then saves. Workers:486–501,2924–2946 maps save_note = saved → Saved, empty → SavePending, anything else including saved_partial and snapshot_failed → SaveIncomplete. These phases all count as signed in (Workers:2555–2568). No pending/incomplete badge or retry appears. A previous note is not a receipt for the latest return. The viewer's success message describes control only.

### Browser status translation

FACT sources are Workers:2406–2433 → Console:753–759,789–803 → Model:495–503 → Status:1–22, U/ui/index.tsx:118–129, Apps:161–188. Unknown server input normalizes to none. The mounted UI derives its own reasons instead of using every fallback hint.

| State | Screen and actual evidence | Mapping and gap |
|---|---|---|
| login_required | Waiting for sign-in, Start sign-in, sometimes Pending trusted logins. Non-ready, no handoff. | ACTION_REQUIRED. Member-level pending link presence does not identify this Work (Console:286–295,841–847). |
| expired | Sign-in expired, Sign in again. No live match, Saved::Ended. | EXPIRED for elapsed validity. Corruption needs UNAVAILABLE or recovery, not an invented timeout. |
| none | Not signed in, No saved sign-in, Start sign-in. No standing or normalized unknown. | ACTION_REQUIRED if absent. Unknown should be UNAVAILABLE. |
| saved | Saved sign-in, account not verified, Start sign-in. Usable snapshot **or** ready restored browser. | No unique mapping. ACTION_REQUIRED to open/check a snapshot, CONNECTED only for proven live control with qualification. Activity:201–203 incorrectly predicts “Signed in” for storage alone. |
| ready | Signed in, Redo sign-in. Any non-restored ready browser wins. | CONNECTED for browser control only. Target login and persistence unproven. |
| human | Human control, Redo sign-in. A previously ready browser handed to a person. | ACTION_REQUIRED to return control for AI use. Mounted screen lacks the fallback's direct return instruction. |
| unavailable | Unavailable, Status unavailable right now, Redo sign-in. Live table try_lock failed. | UNAVAILABLE. Refresh status first. No evidence of lost credentials. |

Workers:2684–2703,2714–2768 distinguishes upstream_expired, too_old, native_expired, empty after filtering, and unreadable. Inspection can see an ended record before cleanup removes it (Workers:3931–3970,4023–4052). The next read can become none. No permanent expiry history follows from absence.

**Different consumer.** C/tools.rs:268–327 filters the supplied live site, reports ready/open/ai even for restored_unverified, folds non-ready into login_required/open/human, and can expose saved_sign_in and sign_in_ended. Its reauth_required is false for ready or usable storage. Portal aggregates across Works. Without a ready winner the last human/login_required visited can replace the other, while restored saved only fills an empty slot. Workers:793–841 selects attended open Work, otherwise most recently active, otherwise console scope. A waiting viewer can be shared for the same member/site, while restored browsers are separate. The status winner need not be the activation target.

### Browser errors

| Path | FACT visible result | Gap |
|---|---|---|
| Single add vs batch | Console:1010–1019,1057–1066 shows 429 Too Many Requests for single SITE_BUSY, otherwise generic origin/certificate or DP/policy guidance. Batch shows “Sites could not be added” and raw code. | Capacity can look like a certificate problem. |
| M/sites | Console:66–79,1140–1166 shows 409 “Site action unavailable”, code and Return to sites. SITE_BUSY, LIMIT_EXCEEDED, VIEWER_UNAVAILABLE, OUTCOME_UNKNOWN, REAUTH_UNAVAILABLE, AUTH_REQUIRED, SITE_UNAVAILABLE, INVALID_INPUT and CONNECT_VIA_ASSISTANT are mappings, not proof every branch emits them. Workers:844–875,920–928,1289–1313 shows contention, capacity and viewer setup. | No advice on freeing capacity, recovery, or checking uncertain effects. Disconnect failures can collapse into OUTCOME_UNKNOWN. |
| Assistant site link | G/site_ticket.rs:42–57,324–346,450–504 has separate failure pages for DNS, TLS, launch, navigation and restore, transient retry or sign in again. Allowed refusal codes get “Site unavailable” and a request for a new AI link. Others use fallback. | These hints do not automatically reach M/sites. |
| Portal controls | Portal:250–272 returns denied/item gone, invalid request, session expired, outcome unknown with check-before-acting, or temporarily unavailable with reconnect and Return to Reach. | The specific backend cause may be lost. A conflict is not proof that nothing changed. |

## C. RDP desktop

| Step and screen | Request → handler → state | Gap |
|---|---|---|
| Find an existing IronRDP target. | Desktop:165–260,278–331 builds an operator roster and resolves allowed targets for the member → Runtime:220–230,243–284 → GET M/ via Console:531–569, Model:574–629 → Apps:105–146. | No Portal RDP registration POST. Add sites is web/DP only. With no Work, detail shows “연결된 세션 없음” and Disconnected. AI must open Work first (C/work.rs:178–211). |
| Select the Work's Sign in. Target login also offers Start desktop login. | Model:552–599, Apps:92–104,126–141 → POST M/portal with action=login, surface=desktop, id, work, generation, empty site → Portal:879–913,938–976 → Runtime:347–373 → Desktop:2143–2208. Checks actor, current owned Work before and after, allowed target, scoped desktop_login and trusted local redirect. | login_generation is the Work generation as a string, not a ticket counter. Only none/disconnected get a form. Target warns about replacement. Applications does not. |
| Link opens a separate sign-in page. | Login:28–29,136–175,204–248,322–390. Issue checks eligibility and replaces the earlier ticket for that member + scoped target. GET /native-login/desktop/{token} binds member fingerprint, browser session and CSRF. Unauthenticated bounce offers Reach login with next. Link lasts 30 min unopened, form 10 min from first GET. | No worker or slot yet. Reopening can change the form proof. Invalid/expired/wrong-owner link gives “Desktop sign-in unavailable” and asks AI for another (Login:306–311). |
| Check alias and certificate prefix. Enter remote username, password and domain here only. | POST same path → Login:388–455,505–555 verifies proof and consumes ticket before begin/submit → Desktop:2041–2098,1397–1559,1585–1777 → ../rdp/worker/src/connect.rs:1–2, engine.rs:62–109,283 onward. Pinned transport precedes CredSSP/NLA. | ACTIVE is a heading on the result page (Login:644–652). No automatic viewer or Portal success redirect. |
| Ask AI for human control of an active desktop. | MCP site_request_control → C/desktop/mcp.rs:494,512–538 → G/desktop_viewer.rs:31,125–167,193–242 → GET /native-login/desktop-view/{token}, GET frame, POST input or return → C/desktop/view.rs:43–111. | Control has a separate lease. Returning it differs from ending the desktop. No direct viewer button in Apps:121–145. |
| Sessions → End desktop, then sign in again if needed. | Activity:118–145, Portal:823–845 → Model:552–573 → POST M/portal action=desktop + confirm=yes → Portal:898–907,974–981 → Runtime:407–426 → Desktop:2190–2211,1780–1816. | A disconnected row has no End desktop. Ending Work has wider scope. |

**Status facts.** Desktop:806,835–889,1138–1152,1556–1559,1611–1615,1719–1749 → Runtime:263–284 discards last_result but includes login progress. Model:146–174,582–614 → Status:24–48, Apps:77–91,105–145. Applications aggregates distinct labels in detail, shows Work name plus available action/controller, and uses browser auth for list pills (Apps:328–333, U/ui/index.tsx:125–127). Desktop registration has sessions but no auth, so the list pill can be absent.

| Core state | Visible result in Applications | Mapping and gap |
|---|---|---|
| Missing summary / zero Works | Unavailable / Disconnected | UNAVAILABLE / ACTION_REQUIRED to open Work. Zero Works is not a dropped connection. |
| none / disconnected | Waiting for sign-in, Sign in per eligible Work. Status helper separately says Not signed in / Disconnected. | ACTION_REQUIRED. No distinction between never started, ended, failed or timed out. EXPIRED needs evidence. |
| link_pending / form_open | Progress alongside session state in Model:160–173 and Status:42–48, omitted by Apps detail. | ACTION_REQUIRED to open/finish existing form. Another Sign in may replace it. |
| connecting / authenticating | Connecting / raw authenticating | Neither fits four terminal categories. Show in-progress separately with check status. |
| auth_required | Raw auth_required, no Apps login form | ACTION_REQUIRED in credential tab. No recovery direction on card. |
| active / connected | Connected, possibly AI or human control | CONNECTED for active. connected is a UI synonym, no corresponding manager transition found. Control owner remains separate. |

**Failures on the credential page** (Login:555–606,609–704). HTTP 200 can carry any of these outcomes. Portal login issuance itself can instead lose the cause when no login_url returns (Runtime:367–373 → Portal:250–272).

| Result | What the person is told and what follows |
|---|---|
| AUTH_FAILED | Username/password rejected, lock status unknown. If allowance remains and a fresh check permits it, a new one-use form appears. Check username, domain and password. Otherwise ask AI for a new sign-in. |
| ACCOUNT_LOCKED, ACCOUNT_DISABLED, PASSWORD_EXPIRED, ACCOUNT_RESTRICTED | Specific Windows condition. Authorized person must unlock, enable, change password or permit login. Retrying will not help. Lockout pauses attempts. |
| CONNECT_FAILED / CONNECT_TIMEOUT, CERTIFICATE_MISMATCH, PROTOCOL_REJECTED | Could not reach in time, wrong pin, or protocol refused. No password tried. No direct remediation beyond new-link guidance. |
| AUTH_RESULT_UNKNOWN | Credentials sent, no answer, possible failed attempt counted. No assertion of rejection or automatic replay. |
| SESSION_LIMIT, RETRY_LATER | No slot or attempts held. When supplied, remaining Reach budget, local/domain scope and approximate wait are shown. This is separate from the Windows counter. |
| Other accepted codes including server disconnect, cancellation, busy or cleanup failure | Code plus “The sign-in did not complete.” Used link, request another. Unknown backend codes fall through to CONNECT_FAILED (Login:555–582), so the displayed cause can be misleading. |

## D. Native API on a registered DP

| Level and user step | Request → handler → state | Gap |
|---|---|---|
| 1. Sign into Reach. 2. Add DP with requested account, then use Browser sign-in and handback. | A and B above. Console:982–1018, Model:470–487, Apps:182–206 display requested account as unverified. C/native.rs:38–44 requires DP + nonempty account. Workers:1168–1174,1219–1221 passes account only when Native reads enabled. | No separate Portal Native password or tenant selector. A Browser badge cannot certify account binding. |
| 3. Automatic optional account binding on the returned page. | B/playwright_session.mjs:496–505 → B/registered_native_reads.mjs:539–575. Exact page and epoch, VERIFYING, fixed evaluator, identityBinding against requested account, pin and recheck in AI phase. B/read_catalog.mjs:9–14,46–60,1903–1915 reads /auth/build_hash, compares SHA-256 with catalog pin, then /auth/is_authenticated and current-user proof. | “Unsupported product build” is an internal exception. Attach failure can leave Browser usable. No build-specific Portal message. |
| Explicit selected tenant verification through the assistant. | POST /mcp → G/mcp.rs:836 onward, G/catalog.rs:33,89,544 → C/runtime.rs:368–395,427–465 → C/native.rs:375–376 translates work.tenant.verify → C/workers/native_worker.rs:94–175 → B/registered_native_reads.mjs:969–971,1004–1012 → B/read_catalog.mjs:77–84,6610–6621. | Missing live binding yields AUTH_REQUIRED on that carrier. Invalid selection is rejected. Unseen roster ID yields NOT_OBSERVED. No corresponding Portal action or reason. |
| Check Applications Engines or Sessions. | Validated OK stores Work generation, worker generation, control epoch, page and tenant (C/workers/native_worker.rs:23–58,155–175). GET M/ → Console:810–819 → Runtime:217–219 → Workers:3060–3126 → Apps:165–170,198–206. Sessions obtains per-Work native strings via Runtime:243–261, Model:211–218, Portal:810–820. | Best status over Works hides weaker scopes. No active health probe on render. |

| Native text | FACT | Mapping and gap |
|---|---|---|
| unavailable | Busy live table, no matching live browser, ineligible target or no Portal provider. | UNAVAILABLE or ACTION_REQUIRED to open a browser. Even plain web sites can carry this engines text. |
| off | Eligible matching live entry with Native reads disabled. | UNAVAILABLE. Without an entry even disabled deployment can look unavailable. |
| candidate | Eligible enabled entry lacking current proof, including a non-ready browser, ended worker or stale epoch. | Ambiguous. Missing account binding, unsupported build and unverified tenant have no separate Portal reason or next step. |
| tenant verified | Ready nonclosed live worker and current verified binding for that Work/worker/epoch. | CONNECTED only for that scoped proof. No entitlement to arbitrary operations. |

B/read_catalog.mjs:6614–6621 explicitly reports roster completeness or authorization as unverified. Some operations separately check exact organization ownership and identity (1979–1997). A roster observation cannot stand in for those checks. Workers:506–518 increments the epoch on takeover. An unrelated Work's verified tenant cannot authorize the current one.

## E. Claude and ChatGPT OAuth

| Step and visible state | Request → handler → state | Mapping and gap |
|---|---|---|
| AI clients → copy Reach address. Create MCP app in ChatGPT or add custom connector in Claude. | GET M/portal/clients → Portal:637–653,720–781 → Activity:47–57,169–197. Client may POST /register → OAuth:310–313, Routes:40–83. Validates callback policy, public auth method none, no secret, permitted grants/response types, stores generated client ID. | ACTION_REQUIRED. Dynamic registration is client-side and creates no member grant. Unsupported metadata yields invalid_client_metadata. Exact external client UI unverified. |
| Start OAuth. Reach may say Sign in first. Approve MCP connection shows gateway, callback origin, member and a product-password warning. | GET /authorize → Routes:10–38, Consent:95–280 → M/?resume=… → Console:539–558. POST /authorize with request + decision → Consent:283–317 checks browser/member and pending request. | ACTION_REQUIRED. Continue permits authorization. Cancel redirects with access_denied, state when present and issuer (Consent:329–340). Invalid flow can say only “Connection approval unavailable.” (547–552). |
| Continue. Browser may display Preparing your DP sign-in, a pending link or Sign-in complete / finishing automatically, then callback. | Consent:342–487 → /authorize?continue=1 → OAuth:563–701 → C/runtime.rs:165–203,224–230 binds current member and invitation fingerprint. | Pending, no final category yet. The continuation is conditional. Core approval here requires no DP login. Completion wording precedes confirmed token exchange. |
| Client exchanges code and later refreshes. | POST /token → Routes:85–119 → OAuth:702–795 checks client, unexpired code, S256, redirect, resource and proof, consumes code and issues/persists grant and tokens. OAuth:796–951,1000–1030 rotates refresh tokens, handles joined/retry requests, limits old access lifetime and can revoke on replay. | Expired/used code gives invalid_grant “Invalid authorization code”. Invalid refresh gives invalid_grant “Invalid refresh token” (OAuth:240–242). Client must restart authorization. No Portal error card. |
| Return to AI clients. Active or No connected clients yet. | Runtime:16–24,232–240 → OAuth:337–364 filters unexpired owned records → Portal:733–781, Model:315–323, Activity:126–132,169–197. Shows callback-derived Claude/ChatGPT/Unrecognized client, a 12-character client ID digest, grant ID, mcp:tools and expiry (Activity:85–91). StoredGrant lacks the chosen redirect and approval timestamp (OAuth:337–362). | CONNECTED means grant present, no live client or target test. Callback labels are unverified. No automatic Portal success landing. |
| Revoke grant via item menu and confirmation. | POST M/portal action=revoke + id + confirm=yes → Portal:879–901,974–981 → Runtime:388–397 → OAuth:365–385,1031–1040 → C/runtime.rs:210–216. Redirect clients, row disappears or empty guide. | ACTION_REQUIRED to authorize again. No revoked history or success receipt. Expired, revoked and never connected can look alike. G/mcp.rs:674–682 provides 401 AUTH_REQUIRED with authorize again then initialize for detected revocation. |

The client's POST /revoke endpoint is separate from the Portal form. Routes:120–166 resolves token ownership and invokes OAuth:387–415. It returns an empty success object for a valid request even when no matching owner is found.

## Ending actions and isolation

FACT for successful operations. Registry changes and worker cleanup are distinct. Do not infer rollback from OUTCOME_UNKNOWN. Site posts use Model:95–99. Portal controls use Model:100–119 and required “Confirm this item only” (U/ui/forms.tsx:95–105). A danger style alone adds no confirmation.

| Operation | Current and other Works, later access, other apps/members | Before action and evidence |
|---|---|---|
| Disconnect | Advances revision and deletes saved state atomically, then closes this member's live browsers for this site **across Works**, clears attention and related markers. Work records stay open. Old captures cannot restore the old revision. Registration remains, later connection needs fresh state. Other sites, desktops, owners and grants are outside the call. | Apps:211–215 mentions forgetting and keeping registration only. No across-Work warning. Console:1128–1135 → Workers:2387–2404,2239–2266 → G/sites.rs:280–303. Cleanup can fail after deletion. |
| Delete application | Closes same site everywhere first, removes member registration and saved state. Other apps, Work records and OAuth grants remain. Later use requires registration. Changing origin also closes and clears storage. Alias-only edit does not. | Apps:191–198 gives Delete application only. Console:1099–1125 → Workers:2239–2266 → G/sites.rs:305–336. No remote logout guarantee. |
| End working session for this app across all Work | Closes this member's site browsers across Works with save requested for ready entries. Keeps registration, Work records, other apps, grants and other owners. Later restoration depends on save standing. | Scope in button, no save guarantee. Model:506–518 → Console:1133–1136 → Workers:2383–2385,2239–2266,1915–1940. |
| Sessions End Work / MCP work_close | One member + principal + Work. Ends registry generation, public and registered browsers across apps in that Work, attempts save. Desktop sessions become stale and are collected by close_ended on tick. MCP also invokes it after successful close. Other Works, registrations, members and grants remain. New Work needed. | Activity:198–200 says only browsers close, omitting desktop consequences. Portal:792–821 → Runtime:397–406 → L/work.rs:495–504, Workers:2270–2302, Desktop:1879–1911. MCP C/work.rs:212–231, C/runtime.rs:346–364. |
| End desktop | Clears login/view tickets and closes only the bound member/Work generation/target. Work, browsers, roster, grants and other desktops remain. Another login can start subject to limits. | Generic confirmation only. Model:552–573, Runtime:407–426, Desktop:144–158,2190–2211. |
| Revoke grant | Removes selected grant, access, refresh and spent entries and cancels refresh. Other grants and sign-ins survive. Runtime removes approval, **does not close that grant's Works**. Registry may still list them, with no matching client label. Another grant cannot assume that principal. | Activity:194–197 says only that connection stops. No surviving Work explanation. OAuth:132–145,365–385,1031–1040, C/runtime.rs:210–216, Portal:37–42, Runtime:243–261, C/work.rs:178–186. Persistence failure returns unknown after in-memory removal. |
| Portal Sign out (until `81cf78e`; now this browser's sign-in only, see DECISIONS "Who is signed in where") | Valid session removes all that member's console sessions and pending links, revokes member Works, clears evidence, closes public/site workers without final save, deletes registered saved sessions and requests desktop cleanup. Registrations remain. No Enrollment grant removal on this path. Member fingerprint remains, so later OAuth use can still be valid. Other members untouched. | Sign out alone, no impact preview. G/member.rs:272–299, Console:209–216,729–751, Workers:2327–2376, Login:223–227, Desktop:1817 onward, C/runtime.rs:165–203,234–240. Cleanup failure may yield 500. |

**Scope checks.** Browser lookup uses the cookie member's list and UUID, never display alias (Console:1082–1098). Saved paths combine member hash and site UUID (G/sites.rs:293–301). Work selection by the AI uses member and connection (C/runtime.rs:368–405). Portal ownership uses member, ID and generation (Runtime:154–184). Desktop key includes Work, generation and target, then manager indexes by member (Desktop:144–158,1138–1152). Apps:92–141 pairs forms by Work ID and generation and disambiguates equal Work names by creation time and ID suffix. Desktop:225–254 rejects duplicate case-folded aliases for one member. Web aliases are display fields (G/sites.rs:230–244,256–260). Equal web labels still need stable visible disambiguation. OAuth owner checks use stored member/fingerprint, not callback host. Domain account safety budgets may intentionally span desktops (Login:678–685).

## Existing tests to preserve

Source assertions only, not executed. Paths for Gateway tests are relative to poc/reach-core.

| Evidence | Scope and limit |
|---|---|
| crates/reach-gateway/tests/member.rs:31–80, browser_contract.rs:385–432,485–488 | Invitation, idle, rotation, member logout and HTTP remove/logout parity. No proof of every cleanup side effect. |
| Workers:3466–3550,3625–3670,3732–3745,3770–3800,3894–3970 | Current-member handback, refusal, encrypted scope, save phases, restore and expiry reasons. B/native_login_view.fixture.test.mjs:126–180 covers viewer success/failure/readiness using fixtures. |
| Model:1077–1138, Desktop tests C/desktop/tests.rs:35–75,1543 onward,4435 onward,4802–4899,4975–5009 | Member target isolation, Work generation, wrong-password retry, shared budget, link/form lifetime and ticket scope. |
| C/workers/native_fixture.rs:250 onward, C/native.rs:695–705,805–859 | Private tenant binding and validation, no live build or provider qualification. |
| Runtime:439–488, L/work.rs:837–850, Portal:1039–1064,1378 onward | Grant owner/rotation, Work generation and selective close, member revocation, Portal controls and HTTP permissions. |
| crates/reach-gateway/tests/oauth.rs:196 onward,602–662, Consent:582–600 | Endpoint replay, selected owned grant isolation, continuation copy. No external client confirmation. |

No integrated assertion found proving the entire impact matrix for Disconnect, Delete plus grant survival, grant revoke plus open Work survival, logout plus OAuth reuse, or Portal End Work through deferred RDP cleanup. Those rows are call-path findings. Keep separate tests for server effects and visible pre-action explanations.

## Minimal design proposal — no implementation

**Projection first.** Extend Runtime:232–284 Summary with scoped observations and Portal:110–132 with a read-only projection. Build optional connection rows on Model:220–248 Block, grouped under Model:283–314 Model cards, preserving existing forms and fallback. Update portal-ui/model.schema.json:141–165 and U/model.ts:37–55,75 onward together. Use existing Foundation AuthLayout/ProductShell, DetailPanel, StatusPill, ActionMenu and Form (U/main.tsx:56–97, Apps:168–228, U/ui/forms.tsx:95–105). Use the same reason/action in list, detail, Sessions and fallback.

| Field | Proposed meaning |
|---|---|
| kind, registration | browser, rdp, native_api or oauth. Stable registration/target/grant ID, alias and safe origin or callback, capability and presence. Separate rows for Browser and Native on one DP. |
| scope, observed_at, progress | Server-owned member context, Work ID + generation when applicable, safe page/target reference, observation time, pending step. Choose a Work before showing an aggregate winner. |
| target_auth | Evidence kind, control owner, live state, save phase and verification scope. Distinguish control, stored material, account and tenant. OAuth uses not-applicable. |
| ai_access | Independently scoped grant state and expiry, linked only by known Work principal. No inference of app-specific grants. |
| status, reason | One of action_required, connected, expired, unavailable. Stable safe reason. For pending activity use action_required with check status as the sole action and separate progress. Missing evidence never upgrades to connected. |
| next_action | One existing authorized form/link or guidance. Examples include open Work, finish current viewer, return control, check status, request tenant verification, reauthorize. Revalidate server-side at submit. |
| impacts | Per operation list affected Work count, registration, saved state, other app and AI access effects before confirmation. Refresh after action and on focus. On unknown outcome inspect again before offering retry. |

**UI/projection gaps only.** Expose existing phases, last_result where available, pending form progress, expiry reason while present, per-Work state and granted scope. Disambiguate equal names with origin or safe ID. Correct “Redo”, empty states, continuation copy and impact warnings. Keep credentials in their existing surfaces. No shared password form, new secret store, NLA or credential-page change, grant policy change, or UI-derived authority.

### Needs Core/state change

1. Generic target identity and continuing session validity need a supported per-target proof contract to claim verified login. Without it report browser control and unknown identity.
2. Selected-Work Browser activation needs an explicit validated scope in the action and worker selection path. Guaranteed fresh reauthentication needs an explicit operation beyond current reuse.
3. Distinct Native build, account binding and tenant failure reasons need scoped safe outcomes propagated from the page adapter and invalidated with worker/control changes. Portal-initiated tenant verification needs a server operation if required.
4. Persistent “expired”, “revoked” or “failed” after record cleanup needs bounded reason history. Distinguishing individual save attempts needs correlation beyond last note. Current snapshots alone cannot reconstruct those events.
5. (Answered 2026-12-29: a Platform Administrator registers desktops in the portal, see [ADMINISTRATION](ADMINISTRATION.md#remote-desktops).) Self-service desktop registration, if required, needs approved roster management and permission contracts. Existing owner configuration remains authoritative. An independent Native-only disconnect would likewise need scoped binding invalidation.
6. A claim of live AI connectivity needs an observation beyond a stored grant. Any requirement to close Works on revoke or revoke grants on logout would change lifecycle semantics and needs separate approval.

**Unverified boundary.** Real DP build and roster behavior, external OAuth client callbacks and live NLA outcomes require separately authorized qualification. No owner credentials are needed for this trace.

### Ten highest-priority status ambiguities

1. Browser Signed in can mean approved-page control alone.
2. SavePending and SaveIncomplete look identical to Saved on a ready browser.
3. Any ready Work can hide another Work waiting for login or handback.
4. Redo sign-in can reuse an already ready browser without prompting.
5. Saved sign-in conflates a dormant snapshot and an open restored browser.
6. Sign-in expired includes unreadable or empty state and can silently become none.
7. Desktop Waiting for sign-in hides a pending form, failure or disconnect, and no Work looks disconnected.
8. Native candidate hides unsupported build, absent binding and missing tenant proof.
9. Tenant verified can describe another Work and does not certify operation authorization.
10. OAuth Sign-in complete can precede exchange, and Active means an unexpired grant rather than confirmed client connectivity.

## AI clients after ACLI

At code exchange Reach records the host of the selected registered redirect only
after checking the callback policy. The portal maps that host through
`client_label`. Client names, IDs and lists of possible redirects do not identify
the connection. **Unavailable** means no readable verified host was recorded,
including grants issued before this change. A verified host outside the label
table still appears with **Unrecognized client**.

The sealed grant snapshot is unchanged for rollback. A separate authenticated
record under `grant-display/oauth/<grant-id>` stores only the host and creation
time in Unix seconds. Grant removal prunes the record in the same transaction.
**Connected** shows the creation date. **Last used** shows the latest successful
access-token validation or refresh observed in this process and disappears on
restart. Neither date is inferred from expiry. Missing or damaged records
suppress both dates and do not affect grant checks.
