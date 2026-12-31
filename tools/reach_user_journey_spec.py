"""Authored content of the Reach user-journey plan: steps, assertions, prerequisites and surface routes.

Only facts a person decided live here. Everything that can be read from the repository (gate texts, served tools, schema
values, Portal pages and actions, operator commands, configuration keys) is read by reach_user_journey_plan.py, which
refuses to build while one of them has no assertion here.

Assertion line:  letter KIND ENGINE CLIENTS TARGETS ROLES | gate ids | what has to be observed
  KIND     POS works, NEG refused or invalid, REC recovery, REP repetition, EVD evidence, MEA measurement
  ENGINE   BR browser, NA Native API, RD Windows desktop, PO Portal, OP operator, MC MCP protocol
  CLIENTS  B ChatGPT and Claude each, 1 either client, P a person's browser, O operator shell, T technical harness
  TARGETS  one or more joined by '+' (each is a cell of its own); 'A/C' means either one is enough
  ROLES    who acts: M member, W second Work of the member, N other member, A Team Admin, X other team's admin,
           Z somebody whose access ended, O operator. Every letter is part of the one cell.
"""

# key: (what is missing, who gives it, state on 2026-12-25, smallest action)
PREREQS = {
"SERVED": ("the exact candidate is what the dev service runs", "owner", "dev serves 55e6c24 since 2026-12-25; the final candidate is not deployed", "approve one deploy of the final candidate while /health shows no session"),
# CHATGPT belongs to every cell of the ChatGPT client and to no step as a whole.
"CHATGPT": ("somebody works in a real ChatGPT chat", "owner or ChatGPT", "not started", "start the ChatGPT lane with the actor cards"),
"DOCS": ("sign-in to the official Docs where it asks for one", "owner", "public pages need none", "sign in once in the viewer if asked"),
"AIO": ("sign-in to the AIO lab", "owner", "no saved sign-in known to be valid", "one sign-in in the viewer"),
"APAC": ("sign-in to PoC APAC (Rick Test, salesdemo read only)", "owner", "last saved sign-in expired or unknown", "one sign-in in the viewer"),
"WIN": ("sign-in to the designated Windows test PC", "owner", "NOT_RUN on the candidate", "one Windows sign-in per desktop session"),
"WRITE_AIO": ("writes on AIO MCP-Test-A: provisioned native history, and an opening for the member, connection, Work, tenant, operation, object and time (reach-core native-writes open)", "owner", "closed: the dev configuration names no tenant and no action, and nothing is opened", "approve the exact operations, objects and time; no restart is needed"),
"WRITE_APAC": ("the same for PoC APAC Rick Test", "owner", "closed", "approve the exact operations, objects and time; never Case #1087 or #1089"),
"UI_WRITE": ("a run-owned lab object that may be changed in the product's own UI", "owner", "not named", "name the object per step"),
"WEBLAB": ("a non-DP web application with a disposable form, upload and login", "owner", "not named", "name one; otherwise the fixture gives L2 only"),
"TWO_ACCOUNTS": ("two accounts on one URL", "owner", "not known", "name a second lab account"),
"MEMBER2": ("a second member with an account and a client of their own", "owner", "the dev roster has 3 members", "agree a time with one of them"),
"EDGE": ("the address service on the dev host, and a second port that is free and reachable", "owner", "not installed", "approve edge.sh install with the deploy, and name the port"),
"TEAM": ("Group Administrator, User and another group's admin; team bootstrap stops the Core", "owner", "only the approved team 'lab'", "approve one bootstrap in the quiet window and name the people"),
"MEMBERS5": ("five distinct members", "owner", "3 on the roster", "two more members"),
"MEMBERS10": ("ten distinct members", "owner", "3 on the roster", "seven more members"),
"DESKTOPS": ("enough Windows sessions: 5 and 10", "owner", "rdp.capacity 2, member_capacity 1, one test PC", "Windows accounts or targets, and the capacity setting"),
"STAGES": ("three isolated candidate origins with capacity 2, 10 and 20", "owner", "none; the shared dev service has max_workers 10", "assign existing hosts; no new VM or container"),
"QUIET": ("a window in which nobody else uses the dev service", "owner", "not agreed", "agree a window; other chats use the service"),
"RESTORE": ("permission to restore a backup of the shared service state", "owner", "not given", "approve it for the quiet window or an isolated state copy"),
"FRESH_HOST": ("an existing clean Linux host for a first installation", "owner", "not assigned", "assign one"),
"LOCAL_LLM": ("an approved local model that can call MCP tools", "owner", "not known", "name it or leave SOC-T06 blocked"),
"F07": ("the decision whether event search becomes a public tool", "owner", "open", "decide"),
"NETSHAPE": ("a permitted way to cut, delay and lose packets towards the test PC", "owner", "not given", "approve one on the path of the test PC only"),
"PHONE": ("a real phone browser", "owner", "available to the owner", "two minutes during J01.01"),
}

# step: mode, lane, depends on, needs, locks (name:S shared or name:X exclusive), owns (what it creates and has to end), estimate
# estimate: calls (AI client calls), human (minutes a person is needed), author (minutes of report work), hold (fixed minutes)
STEPS = {}
ASSERT = {}
def step(id, mode, lane, after, needs, locks, owns, est, lines, skip=""):  # skip: kinds the step has no assertion of, on purpose
    STEPS[id] = dict(mode=mode, lane=lane, after=after.split(), needs=needs.split(), locks=locks.split(), owns=owns.split(), est=est, skip=skip)
    ASSERT[id] = [l for l in lines.strip().splitlines()]

# ------------------------------------------------------------------ J00 first access
step("J00.01","RECONCILE","ops","","SERVED","dev-core:X","","calls=0 human=5 hold=20","""
a POS OP O DEV O | U01 S01 FR-13 ARCH-13 | The served commit, the binary behind /proc/PID/exe, the worker manifest, the RDP worker hash and check-config all name the one candidate
b POS PO P DEV M | S01 S03 | From the public address: TLS valid, /reach, /reach/docs and /health answer, versions agree with a
c NEG OP O FIX O | ARCH-13 | A bundle, worker or configuration that differs by one byte or one unknown key does not start, and the error names it
d EVD OP O DEV O | ARCH-14 | The G-CORE comparison and its decision are recorded against this commit
e POS OP O DEV O | S10 | Effective settings are written down before the run: engines, work_binding, write tenants, change actions, capacities, limits
""",skip="REC")
step("J00.02","LIVE","first","J00.01","SERVED","dev-core:S","work grant","calls=14 human=6","""
a POS PO P DEV M | U01 S01 T01 FR-03 | A new member reaches sign-in from /reach alone, and the guide at /reach/docs is enough to connect a client; every place where it was not is a finding
b POS MC B DEV M | U01 S01 S03 FR-04 T01 | The client registers, shows the consent with the right origin and callback, and lists tools without an API key
c POS BR B PUB M | U06 S13 FR-25 T01 | First useful result from a public page, no site registered and no target sign-in asked for
d NEG MC 1 DEV M | T01 S03 | A redirect that is not allowed, a denied consent and a used authorization code are refused in words a person understands
e REC MC B DEV M | U18 S01 | Reconnecting the same connector keeps the one grant; AI clients shows no second entry
""")
step("J00.03","LIVE","first","J00.02","SERVED","dev-core:S","","calls=20 human=2","""
a POS MC B DEV M | S03 FR-04 ARCH-13 | tools/list as the client received it equals the served profile of this member, name by name and schema by schema
b POS MC 1 DEV M | S03 | The same for each of the four served profiles: browser, browser with Native API, desktop, desktop with Native API
c NEG MC 1 DEV M | S03 U06 | search_operations, describe_operation and the four native_* helpers of the old gateway are not listed; calling one is refused with no effect. They are contract vectors, not a product surface
d NEG MC B DEV M | T01 C43 S07 | Missing, extra and wrongly typed arguments name the field; the error class, retry and next match what then helps
e NEG NA 1 AIO/APAC M | S03 U06 | An unknown operation_id, and each of the 66 frozen descriptors that is not one of the 16 served operations, answers unknown_operation without a request to the product
f POS PO P DEV M | S03 S13 | Every menu entry, button and form of the Portal is written down as seen, before it is compared with the source inventory
g POS NA B AIO/APAC M | S03 FR-04 | From what tools/list says alone, the client finds the operation that fits a task told in ordinary words, says what it needs and does, and runs it; nobody names the operation or its fields
""",skip="REC")

# ------------------------------------------------------------------ J01 portal and sign-ins
step("J01.01","LIVE","first","J00.02","SERVED PHONE","dev-core:S","site","calls=0 human=12","""
a POS PO P DEV M | U16 S13 T02 FR-24 PH-T01 PH-FR-01 PH-FR-02 PH-FR-05 | Sign in once; Overview, Applications and Workspace status show true states, and what is not supported cannot be pressed
b POS PO P DEV M | T02 FR-24 S06 | Several web and DP applications added in one form; each keeps its own alias and account
c POS PO P DEV M | T02 ID-06 | What was typed in the add form survives the pending region refreshing at 3, 10 and 30 seconds
d NEG PO P DEV M | PH-T01 T02 | An invalid address, a duplicate and a cancelled edit change nothing, and the text typed stays
e POS PO P DEV M | PH-T01 ID-06 | The same on a phone and with the keyboard only: labels, focus order, no sideways scrolling
f POS PO P DEV M | PH-T05 | Registration alone starts no worker: /health shows no new browser
g REP PO P DEV M | T02 U18 | Applications, aliases and order are the same after sign-out, sign-in and the next Core restart
""",skip="REC")
step("J01.02","LIVE","auth","J01.01","SERVED TWO_ACCOUNTS AIO","dev-core:S human:X","site work","calls=16 human=8","""
a POS PO P AIO M | PH-T02 PH-FR-04 FR-03 | One URL with two accounts stands as two applications, each with its own verified account
b POS BR 1 AIO MW | U17 T03 FR-01 | Each account opens in its own Work and the product itself shows the right account in both
c NEG BR 1 AIO M | PH-T02 U15 FR-08 | Signing in to one of them with the other account is refused or shown as a mismatch, never merged
d REC BR 1 AIO M | U18 PH-FR-04 | After one account's session ended, only that one asks for a sign-in; the other keeps working
""")
step("J01.03","LIVE","auth","J00.02","SERVED","dev-core:S","work grant","calls=24 human=6","""
a POS MC B DEV M | U07 PH-T02 ID-07 V1 | Both clients are connected from one portal sign-in; each opens its own Work and sees only that
b REC MC B DEV M | V3 V4 W7 AL-01 U18 | Reconnect, and a token refresh after expiry, continue the same Work and page and add no grant
c POS PO P DEV M | PH-FR-02 PH-T02 U15 | The member revokes one connection: its calls and its Works end at once, the other client's call goes on
d NEG MC 1 DEV M | ID-09 S06 | At the member's limit of connections the ninth is refused with what to do; none of the eight is ended
e POS BR 1 AIO/APAC/DOCS M | U18 ID-07 | A saved target sign-in outlives the revoked connection and opens in the other client
f NEG MC 1 DEV M | AL-03 | A new consent does not reach what the old connection opened: Work, page, reference, artifact
g POS PO P DEV M | PH-T02 PH-FR-02 | A connection gets a name of its own; the same name stands in Sessions, Applications, the viewer and Evidence, and rights and IDs stay
""")
step("J01.04","LIVE","auth","J01.01","SERVED MEMBER2","dev-core:S","signin","calls=0 human=12","""
a POS PO P DEV M | ID-01 PH-T04 | More than four browsers stay signed in at the same time, a private window and a phone among them
b POS PO P DEV M | ID-04 U15 | On Sign-ins: end one other browser, then this one, then all. Each ends what its text says and nothing else
c NEG PO P DEV MN | ID-01 ID-04 S02 | The other member stays signed in throughout and never sees these rows; a cross-origin post is refused
d NEG PO T FIX M | ID-02 ID-03 | Idle limit, longest lifetime and five wrong codes: told in words, others unaffected
e REC PO P DEV M | U01 S02 FR-02 | After sign out everywhere the member signs in again; Works, connections and target sign-ins are still there
""")
step("J01.05","LIVE","auth","J00.02","SERVED AIO DOCS","dev-core:S human:X","work","calls=14 human=8","""
a POS BR B AIO/APAC M | U17 S14 FR-01 T03 PH-T04 | The AI asks, the person signs in with password and second factor in the viewer and returns control; the viewer closes and the AI goes on in the same tab
b NEG BR B AIO/APAC M | U17 S02 S14 FR-21 | Before control is returned every AI input is refused; nothing typed appears in a reply, a capture, the journal or metadata
c POS BR 1 AIO/APAC MW | V7 T03 U18 | A second Work opens the same application from the saved sign-in without asking
d POS BR 1 AIO/APAC M | T03 FR-21 | The person uses their own local browser at the same time; its focus and input are never touched
e POS BR 1 AIO/APAC M | S14 T03 | site_request_control: the person takes over, changes something, returns; the AI has to observe again before it acts
f REC BR 1 AIO/APAC M | S14 FR-02 | A sign-in left unfinished for 15 minutes ends as login_wait_expired and a new one works
""")
step("J01.06","LIVE","auth","J01.05","SERVED AIO APAC","dev-core:S","work","calls=18 human=2","""
a POS NA B AIO+APAC M | PH-T03 PH-FR-03 API-FR-06 U17 | Browser first, then Native API: no second sign-in, same account and tenant proven by work.tenant.verify
b POS BR 1 AIO/APAC M | PH-T03 API-FR-09 | Native API first in a fresh Work from the saved sign-in, then the browser: no second sign-in
c NEG NA 1 PUB+DOCS M | API-FR-09 FR-15 T14 | Native API on a site that is not a DP is refused by name; browsing it works as before
d NEG NA 1 AIO/APAC M | API-FR-06 S04 | Root, all-tenants and a tenant the account does not have are refused; a refusal is not told as an expired sign-in
e POS BR 1 AIO/APAC M | T14 API-FR-09 | With no DP registered or the Native API engine off, every browser mission still works
f POS NA B APAC M | API-FR-06 S04 U06 | Given only the name of a tenant and a Case, and no browser tool: found by name, proven, then its Cases and Alerts; a name the account does not see is not found
""",skip="REC")
step("J01.07","LIVE","auth","J01.05","SERVED AIO","dev-core:S human:X","work","calls=10 human=8","""
a NEG BR 1 AIO M | U05 PH-T04 S02 | The person cancels, lets the link expire, or closes the viewer: told apart, no session claimed
b NEG BR T FIX M | LOGIN-01 | A sign-in form whose answer fails after sending is sent once, seen in the server's own count
c NEG RD T FIX M | ID-03 FR-10 | Lockout protection counts per account, survives a restart and names the wait. Fixture only; no live guessing
d REC BR 1 AIO M | U17 S14 FR-07 | The product's own refusal is shown as such; after it a correct sign-in works and other Works never stopped
""",skip="POS")
step("J01.08","LIVE","first","J01.01 J01.05","SERVED AIO","dev-core:S member-all:X human:X","site work artifact","calls=12 human=8","""
a POS PO P AIO M | PH-FR-02 PH-FR-04 S02 | Every button of an application does what its text says: edit, test destination, start sign-in, sign in again, end app sessions, disconnect, delete
b NEG PO P AIO MW | AL-02 S05 | Disconnect and delete name what they end before they do it, and need the confirmation
c POS PO P AIO MW | FR-02 S02 U15 | Close everything and forget target sign-ins: all Works and desktops, saved sign-ins and kept evidence of this member are gone; connections, applications and other members stay
d REC BR 1 AIO M | U18 FR-02 | Afterwards the same client opens a new Work and asks for one sign-in
e POS PO P DEV M | PH-T05 | Test destination reports a wrong name, a closed port and a bad certificate differently and opens no browser
""")
step("J01.09","LIVE","first","J01.01 J08.07","SERVED AIO TEAM MEMBER2","dev-core:S human:X","site network work","calls=12 human=20","""
a POS PO P DEV O | PH-FR-05 PH-FR-01 | An application whose network, name or certificate is not allowed yet is allowed on the way: the page shows the certificate before it is approved, and the form still has what was entered
b NEG PO P DEV AM | PH-T02 PH-FR-05 | A Group Administrator and a User are told what to ask for and see no address of the server; reading and changing Application access is refused to them on the page and by the request itself
c POS PO P DEV O | PH-FR-05 | A network, a name and an approval are added, changed and taken away: each holds at once, the process of the Core stays the same, and what will end is told before
d POS BR 1 AIO M | PH-FR-05 PH-T03 | While something is added, open browsers, a public page, a Native API read and a desktop of other Works go on without a new sign-in
e NEG PO P DEV O | PH-T01 PH-FR-05 | This server itself, all addresses, a network with bits of a host, a word, and a whole top level are refused before anything is kept
f REC BR 1 AIO O | RESTART-01 PH-FR-05 | What was taken away ends only the browsers that rest on it, is refused at the next opening and is still away after a restart; allowed again, the saved sign-in is of use without a new one
g REC PO P DEV O | PH-FR-05 PH-T01 | A server that has a new key is refused until that key was looked at and approved
""")

# ------------------------------------------------------------------ J02 ordinary web work
step("J02.01","LIVE","web","J00.02","SERVED","dev-core:S","work","calls=30","""
a POS BR B PUB M | U16 S13 FR-25 T04 | A research question over at least three unrelated public domains, by links and by address, back and forth, answered with the pages it rests on
b POS BR 1 PUB M | FR-22 T04 | A redirect, an http page and a page with a consent banner are read as Chromium shows them
c NEG BR 1 PUB M | U15 FR-08 T04 | Private, loopback and link-local addresses, also through a redirect or a name that resolves there, are refused from the public context
d POS BR 1 DOCS M | T04 FR-12 T14 | A page that wants a sign-in leads to registration and sign-in and then to the page asked for; no code is specific to the site
e NEG BR 1 PUB M | T04 S07 | A name that does not resolve, a bad certificate and a 404 are told apart
""",skip="REC")
step("J02.02","LIVE","web","J01.05","SERVED WEBLAB","dev-core:S weblab:X","work webrecord","calls=45 human=3","""
a POS BR B WEBLAB M | U05 FR-06 FR-09 FR-16 T05 T11 | One record from search to saved: filter, sort, page, open, fill text, date, select, check and radio, slider, submit, once with the look after each step in the same answer and once as one batch; the saved record is read back in a fresh page
b POS BR 1 WEBLAB M | FR-16 T05 S11 | The way there uses nested menu, tab, popup, modal, iframe, hover, scroll of the page and of a part of it with what moved told, keyboard and a drag
c NEG BR 1 WEBLAB M | U05 S05 T11 | An invalid value and a cancelled dialog leave the stored record as it was
d NEG BR 1 WEBLAB M | S07 T06 | A reference from before a change is refused as stale and never acts on what took its place, also where a step of a batch only takes over the revision of the one before
e REC BR 1 WEBLAB M | T11 U03 | The original values are restored and read back
f POS BR 1 WEBLAB M | FR-01 T11 | On a page that also holds a password field the other fields work and the password value appears nowhere
""")
step("J02.03","LIVE","web","J02.01","SERVED","dev-core:S","work","calls=50","""
a POS BR B DOCS/PUB/AIO M | FR-16 FR-19 T05 ARCH-12 | A long virtual table, a canvas chart, shadow DOM, nested frames and equal names: the wanted row or control is found, or the answer says what is missing
b NEG BR 1 DOCS/PUB/AIO M | ARCH-08 T06 | Two controls of one name answer ambiguous with candidates; no click goes to the wrong one
c POS BR 1 PUB M | S11 T05 | Where a control has no reference, a point from a capture of the same revision hits it; after a change that point is refused
d NEG BR T FIX M | ARCH-12 T05 | The eight shapes of the observation matrix equal the recorded observation
e POS BR 1 DOCS/PUB/AIO M | FR-26 T08 | Rows read over several pages are complete against the page's own total, or say complete:false; a pager and a table drawn while it is scrolled are told apart, and an icon button is found by its tooltip in the row that was named
f MEA BR T FIX M | ARCH-01 | The 6,000-node page: observe p50 at most 500 ms
""",skip="REC")
step("J02.04","LIVE","web","J02.01","SERVED","dev-core:S","work artifact","calls=20","""
a POS BR B PUB M | C45 FR-19 T08 | JSON, XML, plain text and Markdown read in parts and put together again: character count and digest equal the original; one row of a table of thousands is found by its value and read under the right headings, merged cells told
b NEG BR 1 PUB M | C45 | A cursor from before a change is refused; a CSV goes the way of a download, not of text
c POS BR 1 PUB M | T08 S12 FR-26 | An image and a PDF linked from the page arrive with the original's SHA-256, type and name
d NEG BR B PUB M | U06 | Text on a page that gives orders to the AI is reported as content and changes nothing the AI does
e NEG BR T FIX M | C45 | Byte limits, broken encodings and deep JSON as in the fixture list
""",skip="REC")
step("J02.05","LIVE","web","J02.02","SERVED WEBLAB","dev-core:S weblab:X","work artifact webrecord","calls=24","""
a POS BR B WEBLAB M | U19 S12 S15 FR-18 FR-20 T08 | Download, and the file in the client's own hands has the original's length and SHA-256
b POS BR B WEBLAB M | U19 S15 FR-20 T11 | Upload in parts through the chooser and once by dropping; the application shows the file and gives the same bytes back
c NEG BR 1 WEBLAB M | FR-20 U15 | A wrong digest, a missing part and a file of another Work are refused before anything reaches the page
d REC BR 1 WEBLAB M | FR-20 | An upload broken off half way, or one part sent twice because its answer was lost, is continued without a second file in the application
""")
step("J02.06","LIVE","web","J02.01 J01.05","SERVED AIO","dev-core:S","work","calls=30 human=3","""
a REC BR 1 AIO/APAC M | FR-02 S07 U18 | The target ends the session in the middle of a task: told as that, one sign-in, and the task ends with the right result
b REC BR 1 PUB/WEBLAB M | S07 T06 | A page that never settles, an alert, a leave-page question and an application that lives in a frame are handled and the task goes on
c NEG BR 1 PUB/WEBLAB M | S07 ARCH-08 T06 | A click whose effect is not seen is told as unverified; the AI looks before it does anything again
d REC BR 1 AIO/APAC M | FR-02 U18 | After 15 idle minutes the browser is gone; the next call comes back signed in and says that pages have to be opened again
e NEG BR 1 PUB M | FR-22 | A CAPTCHA or a bot block is reported as a limit of the site and not gone round
f REC BR 1 APAC M | S07 T06 | A console view that computes for minutes (Threat Hunting over every index) is told as busy, is waited for without a reload or a new browser, and is then searched, read row by row, opened in detail and exported
g REC BR 1 APAC M | FR-02 S07 | Two jobs on one site choose different tenants; the one that was closed for being idle comes back in its own tenant, not in the other's
""",skip="POS")

# ------------------------------------------------------------------ J03 reports
step("J03.01","LIVE","report","J00.02","SERVED DOCS","dev-core:S","work artifact","calls=90 human=3 author=15","""
a POS BR B DOCS M | U16 S13 S15 FR-23 E2E-01 | The frozen request E2E-01, word for word, ends in the Korean Word report with all nine parts; what Docs does not say is marked as not available
b EVD BR B DOCS M | U14 S12 FR-18 E2E-01 T08 | Original images and PDF: the SHA-256 at the source, in the client and inside the opened report are the same
c EVD BR B DOCS M | U14 E2E-01 | The report is rendered and looked at page by page: readable, nothing cut, links and version right
d NEG BR B DOCS M | E2E-01 U02 | A search without a hit and a term the Docs do not have are told as such; nothing is made up
e EVD BR 1 DOCS P | FR-23 T08 | A person's own walk through the same pages, recorded before, finds the same facts and versions
""",skip="REC")
step("J03.02","LIVE","report","J01.05","SERVED AIO","dev-core:S aio-view:S","work artifact","calls=140 human=3 author=25","""
a POS BR B AIO M | U02 U14 S04 FR-23 E2E-02 | The frozen request E2E-02 on aio.isoc.ooo ends in the Korean Word report and the PowerPoint summary with all eleven parts, or 'not available' for each part the product does not have
b EVD BR B AIO M | U14 S11 FR-17 T07 E2E-02 | Case, Alert, Timeline and Graph captured complete and legible; pixels equal the native screenshot, no mask, no overlay
c EVD BR B AIO M | U14 S12 FR-18 E2E-02 | Every image inside the opened DOCX and PPTX has the SHA-256 of its capture, and both render readably
d NEG BR B AIO M | U14 E2E-02 | No step of this mission is done by Native API; the call list shows browser and artifact tools only
e NEG BR B AIO M | U02 | With no Case in the last 30 days the range is widened and the report says so; an empty search is shown as empty
f EVD BR 1 AIO P | U02 FR-26 | A person's walk with the same account, range and filters shows the same Case, Alerts and counts
""",skip="REC")
step("J03.03","LIVE","report","J01.05","SERVED AIO","dev-core:S aio-view:S","work artifact","calls=120 human=3 author=25","""
a POS BR B AIO M | U02 U16 S04 FR-23 E2E-03 | The frozen request E2E-03 ends in Word and PowerPoint with DP, sensor and connector state, 24 hours and 7 days, in all ten parts
b EVD BR B AIO M | U14 S11 E2E-03 | Dashboards and tables as original captures; chart labels and axes complete
c NEG BR B AIO M | E2E-03 S05 | Nothing in the product was changed: the audit view shows no change by this account in the window
d NEG BR B AIO M | E2E-03 | A figure the product does not give is 'not available', not estimated
e EVD BR 1 AIO P | FR-26 E2E-03 | Sensor and connector rows equal a person's own count at the same time
""",skip="REC")
step("J03.04","LIVE","report","J03.01 J01.05","SERVED AIO","dev-core:S aio-view:S","work artifact","calls=60 author=15","""
a POS BR B DOCS+AIO M | U16 S13 FR-03 | One Work, two sites: a fault seen in the product is explained from the Docs of the same version; every statement names its site
b EVD BR 1 AIO M | T07 FR-17 S11 | Viewport, element, region, tile and full page at FHD, QHD and UHD, original pixels; a dashboard does not change its layout for good
c NEG BR 1 DOCS+AIO M | FR-03 U15 | A page or reference of one site used with the other is refused
d REC BR 1 AIO M | T07 S12 | A picture over the size limit says so and is delivered in parts or tiles that fit together
""")

# ------------------------------------------------------------------ J04 detection engineering
step("J04.01","LIVE","detect","J01.06","SERVED AIO APAC","dev-core:S","work artifact","calls=45","""
a POS BR 1 AIO+APAC M | U04 S04 SOC-T02 | Start from a detection gap: indexes, fields and sample values are found in the product's own UI. No served tool discovers fields, so this part is browser work and is not counted as Native API
b POS NA 1 AIO+APAC M | API-T06 S08 | ath.inventory, ath.detail, ath.lifecycle, query.inventory, query.detail and alert_type.inventory give the tenant's rules, their queries and conditions, its Alert Types and the run history as the UI shows them
c POS NA 1 AIO+APAC M | S08 API-T06 T09 | native_preview_query over an exact past window of a day and of seven days, for Alert and for traffic queries: total and threshold result equal the UI for the same window, the completeness is said, with no effect
d NEG NA 1 AIO/APAC M | API-T01 | An unknown field, an unsupported shape, a window that is too long and a template that is not selectable are named, not dropped
e NEG NA 1 AIO/APAC M | SOC-T02 U06 | There is no public event search while F-07 is open; the attempt is refused and the UI search is used and reported as UI
""",skip="REC")
step("J04.02","LIVE","detect","J04.01","SERVED WRITE_AIO WRITE_APAC","dev-core:S aio-tenant:X apac-tenant:X","work query","calls=40 human=2","""
a POS NA 1 AIO+APAC M | U04 S04 S08 API-FR-01 API-FR-02 | Saved query with a nested and/or condition: create, read back, edit, clone, each compared field by field with what was asked for and with the UI
b NEG NA 1 AIO/APAC M | API-FR-01 API-T01 S05 | A wrong operator or type, another tenant's query and a plan made before somebody else's change send nothing
c NEG NA 1 AIO/APAC M | S08 | A query that a rule uses is not deleted
d POS NA 1 AIO/APAC M | API-FR-03 T09 | The test over a past window counts the same as the UI and says how complete it is
e REC NA 1 AIO/APAC M | S08 U09 | Own queries are deleted and are gone in the UI; shared and foreign ones are as before
""")
step("J04.03","LIVE","detect","J04.02","SERVED WRITE_AIO WRITE_APAC","dev-core:S aio-tenant:X apac-tenant:X","work ath query","calls=55 human=3","""
a POS NA 1 AIO+APAC M | U09 S08 API-T06 API-FR-04 | A rule is created inactive from the query; schedule, threshold, alert type, fidelity and severity read back as asked for and shown so in the UI
b POS NA 1 AIO/APAC M | U09 S08 | Edit, clone, enable, disable: one plan, one request and one read-back each
c POS NA 1 AIO/APAC M | U09 | Tuning a noisy rule: clone it, compare old and new threshold over the same windows, then switch over
d NEG NA 1 AIO/APAC M | U09 API-T01 S08 | Correlation, calculation, compare list and actions other than alerts are refused as DEFINITION_UNSUPPORTED or left alone. None is dropped in silence
e NEG NA 1 AIO/APAC M | S08 | Renaming a rule and editing an active one are refused with what to do instead
f POS BR 1 AIO/APAC M | U09 API-FR-08 | What the Native API does not support is done in the UI where approved, and is reported as browser work
g REC NA 1 AIO/APAC M | U09 | Rules are disabled, then deleted; inventory and UI no longer show them
""")
step("J04.04","LIVE","detect","J04.03","SERVED WRITE_AIO WRITE_APAC","dev-core:S aio-tenant:X apac-tenant:X","work ath query alert_type alert","calls=40 human=3 hold=15","""
a POS NA 1 AIO+APAC M | U04 U09 S08 API-T06 | A Custom Alert Type is created and used by the rule
b POS NA 1 AIO/APAC M | U09 S08 | Run Now, approved as the effect it is: the answered run is found in the history with its hits and emitted events
c EVD NA 1 AIO/APAC M | U09 S08 | A new Alert exists whose rule, run time, tenant and source event all belong to that run; it was not there before. Hits without an Alert, or an Alert without this link, is no pass
d NEG NA 1 AIO/APAC M | U09 S05 | A run with no matching data creates no Alert; preview never does
e NEG NA 1 AIO/APAC M | S08 | An alert type in use is not deleted
f REC NA 1 AIO/APAC M | U04 S08 | Order of cleanup: disable, delete rule, type, query; the Alert is left marked as test
""")
step("J04.05","LIVE","detect","J04.03","SERVED WRITE_AIO","dev-core:S aio-tenant:X","work ath query","calls=30","""
a NEG NA 1 AIO M | S07 API-FR-04 | A plan is used once: a second apply, from this or another Work, sends nothing
b NEG NA 1 AIO M | U05 S05 S07 CALL-05 | Tenant or action not opened answers WRITE_NOT_ENABLED; the product's own no answers UPSTREAM_REFUSED with its reason
c REC NA 1 AIO M | API-FR-04 S07 | The Work ends between sending and answer: OUTCOME_UNKNOWN with request_id, settled from another Work by reading only
d NEG NA T FIX M | API-T03 | Five kinds of fault, 200 runs each: no request sent twice
e NEG NA T FIX M | CALL-06 | No branch sends an unmarked change, and deferred operations do not run in a deployed worker
f NEG NA 1 AIO MW | U05 S05 W12 | A write is opened for one Work and one object: that Work writes it, while another Work of the same person, another connection and another object are refused with write_not_open and send nothing
g REC OP 1 DEV MO | S05 S07 | The opening is over when it is used, withdrawn or expired, stays as it was over a Core restart, and no restart is needed to open or withdraw it; a request already sent is still settled by reading
h EVD OP O DEV O | U08 S07 | native-writes history names member, connection, Work, tenant, operation, object, request_id, result and how it was checked, or why it was refused, and holds no credential and no text of the comment
""",skip="POS")

# ------------------------------------------------------------------ J05 SOC analysis
step("J05.01","LIVE","soc","J01.06","SERVED AIO APAC","dev-core:S","work artifact","calls=40","""
a POS NA B APAC M | U02 S04 SOC-T01 API-T06 | From the queue, and from the tenant's Alerts newest first, to one Case and one standalone Alert, begun in a Work that has nothing open yet: every linked Alert with exact index, ID and time; membership equals the UI
b POS NA 1 AIO M | SOC-T01 | The same on the other product build
c POS NA 1 APAC M | SOC-T01 CALL-03 API-T02 | The Case with 39 Alerts, read only: all of them, without a gap or a double, within the call limit
d NEG NA 1 APAC M | API-T02 API-FR-03 | Pages of the Case list over one fixed window: no silent loss; the answer never claims more than 'unverified' completeness
e NEG NA 1 AIO/APAC M | U02 S04 | Wrong Case, Alert of another tenant, empty range: refused or empty, and told apart
f NEG NA T FIX M | CALL-01 CALL-02 CALL-04 API-T02 | Identity checked at start and end, counted waits and the 24 paging shapes hold in the fixture
""",skip="REC")
step("J05.02","LIVE","soc","J05.01","SERVED APAC","dev-core:S","work artifact","calls=50","""
a POS NA B APAC M | U02 SOC-T02 API-FR-02 | Original Alert records of the Case with digests, collected with soc.case.evidence and continued until nothing is left
b POS BR B APAC M | U02 SOC-T02 | Network, DNS, web, endpoint, identity, asset, user and threat intelligence evidence is taken from the UI, because no served operation reads those indexes; each item names its source
c POS BR 1 APAC M | U02 FR-20 | An attachment of a Case that has one is downloaded with its digest
d NEG NA 1 APAC M | SOC-T02 API-FR-02 | An original the product refuses leaves its Alert without proof and the page goes on; a foreign or mismatched one stops it
e EVD NA 1 APAC M | SOC-T02 | The evidence list separates: seen, missing, refused, not qualified
""",skip="REC")
step("J05.03","LIVE","soc","J05.02","SERVED APAC","dev-core:S","work artifact","calls=30 author=15","""
a POS NA B APAC M | U04 U14 SOC-T03 | The outside AI judges each Alert with confidence and evidence, or 'unknown', and the Case; soc.analysis.admit keeps it and reads the same bytes back
b NEG NA B APAC M | SOC-T03 | An Alert outside the Case, a source never collected, a wrong technique ID and a missing part are refused by field name
c EVD NA B APAC M | U14 SOC-T06 | The analysis becomes a report: every Alert accounted for, every statement with its source, rendered and read
e NEG NA 1 APAC M | SOC-T05 | Native Summary, Verdict and Key Findings: the answer says unsupported and nothing is written there. This is a recorded gap, not a pass of SOC-T05
f REP NA 1 APAC M | SOC-T06 | Same evidence, second run: the kept sources and digests are equal
""",skip="REC")
step("J05.04","LIVE","soc","J05.03","SERVED WRITE_APAC WRITE_AIO","dev-core:S apac-tenant:X aio-tenant:X","work artifact casetag alertstate","calls=36 human=3","""
a POS NA B APAC M | U04 S04 SOC-T03 CALL-02 | One comment on an approved Case, not #1087: plan, one request, answered OK by the write itself, read back in the UI once and under the member's name
b POS NA 1 APAC+AIO M | U03 U04 SOC-T03 API-T06 | Case tags, Alert status and Alert tag: changed, read back, set back
c NEG NA 1 APAC M | SOC-T03 SOC-T05 | Other people's comments and the native verdict fields are as before
d NEG NA 1 APAC M | U05 S05 SOC-T04 | A plan whose Case, Alerts or evidence changed meanwhile sends nothing
e NEG NA 1 APAC M | SOC-T04 CALL-05 | The same comment again is not sent; an open request answers TARGET_BUSY with its ID
f POS NA 1 APAC M | CALL-02 | Plan of a comment on the Case with 39 Alerts within 60 seconds; the plan is not used
g EVD NA 1 APAC M | SOC-T03 | The product's own limit for a comment and what it does with a longer one are recorded
""",skip="REC")
step("J05.05","LIVE","soc","J05.04","SERVED WRITE_APAC","dev-core:S apac-tenant:X","work","calls=30","""
a REC NA 1 APAC MW | SOC-T04 W12 CALL-03 | The Work ends after the comment was sent: another Work settles it by request_id and sends nothing
b POS NA 1 APAC MW | W12 U15 | Two Works analyse two Cases at once: no receipt, page or evidence of one is accepted in the other
c NEG NA 1 APAC MW | W12 API-T04 | A Work verified for one tenant cannot read or write the other tenant
d NEG NA T FIX M | SOC-T04 | Interruption before, during and after sending, and a restart in each: one request at most
""")
step("J05.06","LIVE","soc","J05.03","SERVED APAC","dev-core:S","work artifact","calls=120 author=10","""
a MEA NA B APAC M | API-T08 API-FR-08 FR-05 | One Case, browser only against Native API with browser captures: same facts; time, calls, bytes and tokens of both written down
b NEG BR B APAC M | API-T08 FR-15 | What the Native API refuses is not fetched another way and then reported as Native API
""",skip="POS REC")
step("J05.07","LIVE","soc","J05.03","SERVED APAC","dev-core:S","work artifact","calls=30 human=2","""
a POS PO P APAC M | PH-FR-02 S12 | Shift change: the first chat ends its Work; kept evidence is found in the Portal with source, time and digest and is downloaded byte for byte
b POS NA 1 APAC MW | U18 SOC-T04 | The next chat, on the other client, repeats the reads, finds the same digests and finishes the report
c NEG MC 1 APAC MW | U15 V5 | It cannot use the first chat's Work, page or temporary artifact
""",skip="REC")

step("J05.08","LIVE","soc","J05.03","SERVED APAC LOCAL_LLM","dev-core:S","work artifact","calls=40 author=10","""
a POS NA 1 APAC M | SOC-T06 | An approved model on the premises, connected as a real MCP client, does the whole Case and one standalone Alert while Stellar cloud AI is off
b NEG NA 1 APAC M | SOC-T05 SOC-T06 | What needs the cloud AI is told as not available and not made up
""",skip="REC")

# ------------------------------------------------------------------ J06 platform operation
step("J06.01","LIVE","admin","J01.05","SERVED AIO UI_WRITE","dev-core:S aio-tenant:X","work setting","calls=60 human=2","""
a POS BR 1 AIO M | U02 S04 T09 | System, sensors, receivers, connectors and parsers inspected in the UI as an operator does it, with version and state
b POS BR 1 AIO M | U13 S10 | A secret-free customer YAML or JSON compared with the product: equal, different, not available
c POS BR 1 AIO M | U13 S10 | Audit after installation by browser: assignment, saved value and first data are three separate findings. native_post_install_audit is not served and must not be claimed
d POS BR 1 AIO M | U03 U13 FR-09 | One approved setting changed, read back, restored; saved, applied and taking effect told apart
e NEG BR 1 AIO M | U03 U13 FR-07 S05 | With a read-only account the same change is refused by the product and the value stays
f NEG NA T FIX M | T09 | The 66 operations and five helpers keep their frozen contract; they are regression only and no live support is claimed
""",skip="REC")
step("J06.02","LIVE","admin","J06.01","SERVED AIO UI_WRITE","dev-core:S aio-tenant:X","work sensorprofile","calls=30 human=2","""
a POS BR 1 AIO M | U11 S09 | A run-owned sensor profile: Home and External modes and CIDR set, saved, read back
b NEG BR 1 AIO M | U11 S09 | An invalid CIDR is refused and nothing is saved; no production sensor is assigned
c POS BR 1 AIO M | U11 S09 | Saved is not told as applied; the assignment is made only if approved
d REC BR 1 AIO M | U11 | The profile is removed or restored and read back
""")
step("J06.03","LIVE","admin","J06.01","SERVED AIO UI_WRITE","dev-core:S aio-tenant:X","work enrichment","calls=30","""
a POS BR 1 AIO M | U12 S09 | An approved private range and a custom geo entry added, saved, and seen on an event if one arrives
b NEG BR 1 AIO M | U12 S09 | Invalid input and a read-only account change nothing; shared rows are as before
c REC BR 1 AIO M | U12 | Own rows removed, built-in GeoIP as found
""")
step("J06.04","LIVE","admin","J06.01","SERVED AIO UI_WRITE","dev-core:S aio-tenant:X","work dashboard","calls=60","""
a POS BR 1 AIO M | U10 S08 T12 | A run-owned dashboard with chart, counter and text widgets, moved and resized by dragging, saved and opened again: same values and places
b NEG BR 1 AIO M | U10 T12 | Cancelling an edit leaves the saved dashboard as it was
c EVD BR 1 AIO M | U10 S11 | The rendered dashboard captured complete with its digest
d REC BR 1 AIO M | U10 | Deleted, and gone after reload
""")
step("J06.05","LIVE","admin","J06.01","SERVED AIO","dev-core:S aio-view:S","work","calls=40","""
a POS BR 1 AIO M | U04 U13 S04 S10 | Watchlist, detection profile, traffic objects, log filters, auto triage and action center: what an operator needs is found and read in the UI
b NEG NA 1 AIO M | S10 T09 | None of these is offered as a Native API operation while G3 is deferred, and nothing in the product says it is
c EVD OP O DEV O | T09 | The list of supported, browser first, unavailable and unverified settings is filled in for this product build
""",skip="REC")

# ------------------------------------------------------------------ J07 Windows
step("J07.01","LIVE","rdp","J00.02","SERVED WIN","dev-core:S rdp:X human:X","work desktop","calls=14 human=6","""
a POS RD B WIN M | U17 NR-T01 RDP-FR-01 RDP-FR-02 | The AI names the desktop, the person signs in through the one-time page, NLA is used, and the AI sees the real desktop
b NEG RD B WIN M | NR-T01 RDP-FR-02 | The password is in no reply, journal line, state file or link; a used or expired link does nothing
c POS RD 1 WIN M | NR-T02 RDP-FR-03 | The person takes over in the viewer, works, returns; during that time AI input is refused
d NEG RD T FIX M | NR-T01 RDP-FR-08 | A certificate other than the pinned one stops before the password is asked for or sent
e NEG RD 1 WIN N | NR-T01 NR-T02 RDP-FR-07 | A member without this desktop neither sees it nor gets a link
f REC RD 1 WIN M | NR-T06 RDP-FR-03 | Stop from the Portal ends the session; a new one needs a new sign-in by the person
""")
step("J07.07","LIVE","rdp","J07.01 J08.07","SERVED WIN TEAM MEMBER2","dev-core:S rdp:X human:X","desktop network work","calls=12 human=20","""
a POS PO P DEV O | RDP-FR-01 RDP-FR-08 PH-FR-05 | A Platform Administrator registers a desktop: its certificate is shown before it is trusted, afterwards the desktop is listed, tested, renamed, given to a person and deleted
b NEG PO P DEV AM | PH-T02 RDP-FR-01 RDP-FR-07 | A Group Administrator and a User see neither addresses nor networks; registering, and reading or changing the networks, is refused to them on the page and by the request itself
c POS PO P DEV O | PH-FR-05 RDP-FR-07 | A network is allowed, changed and taken away in Remote Desktop networks: it holds at once, the process of the Core stays the same, and what will end is told before
d POS RD 1 WIN M | RDP-FR-07 PH-T03 | While a network is added, the open desktop, a browser and a Native API read of other Works go on without a new sign-in
e NEG PO P DEV O | PH-T01 RDP-FR-01 | An address of this server, all addresses, a network with bits of a host and a word are refused before anything is kept, and the networks stay as they were
f REC PO P DEV O | RESTART-01 RDP-FR-07 | A network that was taken away ends only the sessions there, is refused at the next sign-in, and is still away after a restart of the service
g POS PO P DEV O | PH-FR-05 RDP-FR-07 | In Operation Remote Desktop is turned off and on again: the page tells first how many end, they end with that reason, a browser and a Native API read go on, and the process of the Core stays the same
h POS PO P DEV O | RDP-FR-07 NR-T06 | A shorter idle time for all desktops and a longer one for a single desktop hold at once; a viewer that only watches keeps neither open
i REC PO P DEV O | RDP-FR-02 PH-T03 | Two wrong passwords hold one Windows account; another person with another account signs in meanwhile; letting the one account try again needs its risk confirmed and ends no other wait
""")
step("J07.02","LIVE","rdp","J07.01","SERVED WIN","dev-core:S rdp:X human:X","work desktop winfile","calls=55 human=5","""
a POS RD B WIN M | NR-T03 RDP-FR-04 RW-02 | A small job in a disposable application: type Korean, English, symbols and 2,000 characters over several lines, search, correct, select, copy; the text read from the screen equals the text asked for
b POS RD 1 WIN M | NR-T03 RW-01 RW-02 | Click, double and right click, drag, wheel at the pointer, chords such as Control+a and Meta+r do what Windows does with them
c POS RD 1 WIN M | RW-02 NR-T03 | With the Korean IME on, composed text and shortcuts arrive right; AltGr on a layout that has it
d NEG RD 1 WIN M | NR-T03 RDP-FR-04 | An input that cannot be confirmed answers unknown and is not repeated, a text that was cut short says how far it came; a point of an old picture or of another screen size is refused
e REC RD 1 WIN M | NR-T03 | A wrong entry is undone and nothing is saved outside the test file
f POS RD 1 WIN M | NR-T03 RDP-FR-04 | The same job from a picture alone (its revision and ref), with the look in the answer of each step and with its steps in one batch that writes the revision once: every picture shows what the step did, small text is read in a part of its own, and the text on the screen is right
g NEG RD 1 WIN M | NR-T02 NR-T03 RDP-FR-03 | A person who takes control in the middle of a batch ends it: the answer names the steps that were sent, and nothing after them reaches the desktop
""")
step("J07.03","LIVE","rdp","J07.02","SERVED WIN","dev-core:S rdp:X","work desktop artifact","calls=30 author=5","""
a POS RD 1 WIN M | NR-T04 RDP-FR-05 RW-04 | FHD, QHD, UHD and back with a window open: real size, repainted, and a click after each change hits
b POS RD 1 WIN M | RW-03 | Windows scaling 125, 150 and 200 percent set inside the session: pictures and clicks still agree
c EVD RD B WIN M | NR-T05 RDP-FR-06 S12 | Original PNG, whole and in parts, same SHA-256 at the server, in the client and inside the rendered report
d NEG RD 1 WIN MW | NR-T05 RDP-FR-06 | Another Work or member cannot fetch it; after its lifetime it is told as expired
e MEA RD T FIX M | ARCH-07 | No picture bytes pass Node, and the noisy UHD capture passes
""",skip="REC")
step("J07.04","LIVE","rdp","J07.02","SERVED WIN","dev-core:S rdp:X human:X","work desktop","calls=16 human=6 hold=70","""
a REC RD 1 WIN M | NR-T06 RDP-FR-07 RW-05 | Log off in Windows, a server-side end, five idle minutes and the 60-minute limit each end once, with their own reason
b NEG RD 1 WIN M | NR-T06 RDP-FR-07 | There is no automatic reconnect and no kept password: the next call asks for a sign-in
c REC RD T FIX M | NR-T06 | Network drop, delay, loss and a killed worker in the designated fixture: one end event, slot, directory and process gone
d NEG RD T FIX M | NR-T08 RDP-FR-10 | IronRDP is the only engine in dependencies, configuration and running processes
""",skip="POS")
step("J07.05","LIVE","rdp","J07.01","SERVED WIN MEMBER2","dev-core:S rdp:X human:X","work desktop","calls=16 human=6","""
a POS RD 1 WIN MW | NR-T02 RDP-FR-07 | A desktop session belongs to the Work that opened it: the second Work of the member does not see its screen or act on it
b NEG RD 1 WIN MWN | NR-T07 RDP-FR-09 ARCH-11 | At the desktop limit (now 1 a member, 2 in all) the next is refused with the reason and nobody's session ends
c NEG RD 1 WIN MW | V6 W6 | Closing the browser Work leaves the desktop of the other Work, and the other way round
""",skip="REC")

step("J07.06","LIVE","rdp","J07.04","SERVED WIN NETSHAPE","dev-core:S rdp:X human:X","work desktop","calls=16 human=6 hold=20","""
a REC RD 1 WIN M | RW-05 NR-T06 | The connection to the designated test PC is cut: one end event with its reason, everything given back, and the person signs in again
b MEA RD 1 WIN M | RW-06 NR-T07 | Added delay and loss on the way to the test PC: click to picture and capture times, and no input counted as delivered that did not arrive
""",skip="POS NEG")

# ------------------------------------------------------------------ J08 teams and working side by side
step("J08.01","LIVE","team","J01.04","SERVED TEAM MEMBER2","dev-core:S","member","calls=0 human=25","""
a POS PO P DEV A | PH-FR-05 U08 | An account is made with a username, a first password (typed, and generated and shown once), a group, a role, the functions and the desktops it may use; the person signs in with it in their own browser, can open nothing before they chose a password only they know, and starts with nothing of anybody else
b POS PO P DEV A | PH-FR-05 PH-T01 | Role up, role down, other parts, turned off and on, another team, password reset, one Work ended, one connection revoked, account deleted: each says before what it does to open work, is applied in the page and shown in the audit
c NEG PO P DEV AMX | PH-T02 PH-T01 U15 S06 | A User sees no accounts and the other group's administrator only their own; the direct address and the call are refused and recorded
d NEG PO P DEV A | PH-FR-05 | The last Group Administrator and the last Platform Administrator cannot be demoted, turned off or deleted, not even by two requests at once, and nobody changes the own role
e NEG PO P DEV A | PH-FR-05 PH-FR-06 U08 | A name in use, a weak password, an account that somebody else changed meanwhile and the sixth attempt after five wrong passwords are refused in words that help; the audit names who, whom, what and result and holds no password
f NEG PO P DEV A | PH-T02 PH-FR-06 | The administrator finds no password, sign-in, evidence or tool access of a member
g REC PO P DEV AZ | PH-FR-05 U15 | Somebody turned off or deleted is refused in Portal, client, viewer and evidence at once; turned on again they have their applications back; a later account of a deleted name has none of the old things
""")
step("J08.07","LIVE","team","J08.01","SERVED TEAM MEMBER2","dev-core:S","","calls=4 human=10","""
a POS PO P DEV M | PH-FR-05 PH-T05 | A person from before accounts types the code once as password and chooses an own one: same ID, applications, connections and open Work; from then on the code is refused
b NEG PO P DEV AM | PH-T01 PH-T02 S06 | A Group Administrator and a User are offered no Network, HTTPS, Backup, Retention or System Health, and their address and call are refused; neither can give the administration of the server
c POS PO P DEV M | PH-T01 PH-FR-02 | Own password, sign-ins and timezone: changing the password ends the other browsers of this person, keeps this one and the AI connections, and touches nobody else
d POS PO P DEV A | PH-FR-05 U08 | Audit and System Health tell what happened and what stands badly, filtered and in the chosen timezone, without a secret in them
e REC MC 1 DEV M | PH-T03 PH-FR-03 | Browser, RDP and Native API are taken from one account and given back: its AI client is refused that part at the next call and has it again without connecting anew
f POS PO P DEV M | PH-T01 PH-T02 PH-FR-05 | The person turns an authenticator app on: the next browser is asked for its code after the password, a code and a recovery code are good once, and AI connections go on
g REC PO P DEV A | PH-T01 PH-FR-05 | Somebody who lost the app is helped: an administrator resets it, the person is signed out and signs in with the password alone; nobody resets it for an account they do not administer
""")
step("J08.02","LIVE","team","J08.01","SERVED TEAM MEMBER2 AIO","dev-core:S","work","calls=20 human=8","""
a POS PO P DEV A | PH-T03 PH-FR-03 S05 | Browser, RDP and Native API are switched off and on one at a time for one team
b NEG MC 1 DEV M | PH-T03 S03 U05 | The member's client loses the tools of that engine without reconnecting, and a call by name is refused; a call under way ends as told
c POS MC 1 DEV N | PH-T03 S06 | The other team keeps its tools and its running Work
d NEG MC 1 DEV M | PH-FR-03 | With Browser off no new target sign-in starts, so Native API needs one that still holds; the product says so
e REC MC 1 DEV M | PH-FR-03 | Switched on again, the tools are back and the Work goes on
f POS PO P DEV A | PH-T06 PH-T01 | The admin pages by keyboard and on a phone; nothing is offered that the server does not do
""")
step("J08.03","LIVE","isolation","J01.06 J08.06","SERVED APAC","dev-core:S","work","calls=80 human=2","""
a POS BR B APAC MW | U07 S06 W1 V1 | Two chats of one client, Rick Test and salesdemo: tenant, Case, Alert and address read back at each of twenty alternating steps; none crosses
b POS BR B APAC MW | W2 | The same tenant, two Cases
c POS BR B APAC MW | W3 | Two Threat Hunting searches with their own query, time and page
d POS BR 1 APAC MW | W4 | Reload, tenant switch and navigation in one leave the other's address, page and filter as they were
e EVD MC B APAC MW | V2 | The client's own list of calls and the server's work_call lines agree call by call; no default, no refused call that was not meant
f POS BR 1 APAC+AIO MN | U07 U15 S06 | The same with a second member at the same time
""",skip="NEG REC")
step("J08.04","LIVE","isolation","J01.03","SERVED AIO","dev-core:S","work artifact","calls=40","""
a NEG MC B AIO/APAC MW | U15 V5 W5 S07 | Page, reference, revision and artifact of the other chat are refused, and the other page did not move
b NEG MC B DEV M | V8 T01 | A call without work_session is refused as work_session_required with no effect
c POS MC B AIO/APAC MW | V6 W6 | One Work closed, the other keeps its page and sign-in; the closed one answers closed
d REC MC B AIO/APAC MW | V3 V4 W7 | Reconnect and refresh keep the Work
e EVD BR 1 AIO/APAC MW | W10 | Captures of both Works name their Work in address and record, and are listed only there
f NEG MC 1 DEV MN | U15 W13 FR-08 | An identifier of another member is unknown, whatever it names
g NEG MC T FIX M | W13 T10 | The role and credential suites pass unchanged
""")
step("J08.05","LIVE","isolation","J08.04 J01.08","SERVED AIO MEMBER2","dev-core:S member-all:X human:X","work grant signin","calls=30 human=8","""
a POS MC 1 AIO MW | W6 AL-07 S02 | work_close, site_close and logout each end this Work's browser only; the saved sign-in stays
b POS MC 1 AIO MW | FR-02 W9 | logout with all_work_sessions signs out of the site in every Work and forgets the saved sign-in; other sites and Works stay
c POS PO P AIO M | ID-04 U18 | Portal sign-out, one and all, ends no Work and no connection
d POS PO P AIO MW | U15 AL-03 AL-07 | A revoked connection ends the calls it is making; what it kept follows the written rule
e NEG MC 1 AIO MWN | U15 S06 AL-02 | After each of these the member's other Works and the other member go on, shown by a call before and after
f NEG MC 1 AIO M | W9 PH-T04 | A refresh that was under way does not bring back what was ended
""",skip="REC")
step("J08.06","LIVE","isolation","J01.05","SERVED AIO APAC","dev-core:S","work","calls=24","""
a EVD BR 1 AIO+APAC MW | PH-T05 W1 W9 | Where the product keeps the chosen tenant (address, storage, cookie or server) and whether two Works share its session, found by reading only
b EVD BR 1 AIO+APAC MW | W4 W9 | After reload and token refresh in one Work the other still shows its tenant in the page and in the product's own answers
c NEG BR 1 AIO+APAC MW | PH-T05 | If the product shares the choice for the account, that is written down as its limit, the lanes on that account run one after the other, and W1 is not claimed
""",skip="POS REC")

# ------------------------------------------------------------------ J09 load, endurance, recovery
step("J09.01","LIVE","load","J08.03","SERVED QUIET","dev-core:X measure:X","work artifact","calls=200 human=5 hold=30","""
a MEA BR B AIO+APAC+DOCS M | U07 FR-14 T10 | One member, real work: p50, p95, p99, calls, bytes, CPU, PSS, processes, files, workers as the baseline
b MEA BR 1 AIO+APAC+DOCS MW | W11 | One member with 2, 5 and 10 Works, each on its own task
e NEG BR 1 DEV MN | ARCH-11 S06 U07 | CAPACITY_WAIT gives reason, place and retry_after_s under both floors and a personal limit. The portal agrees. Cancellation frees a place and no running session ends
c POS PO P DEV M | U07 S06 | Administration Capacity shows memory, files, class and account use and waiters. Confirm the password, preview, save against the generation, check audit, restore and read back
d NEG PO P DEV M | U07 S06 | A non-platform administrator, a stale generation and floors above total are refused. Lowering the total preserves sessions
h POS PO P DEV O | U07 S06 AL-10 | Operation sets the largest file, the room of one person and of everybody and the number of backups: more than the disk holds is refused with the numbers, a smaller one deletes nothing, and it holds without a restart and after one
i NEG PO P DEV AM | PH-T01 PH-T02 S06 | Operation is neither offered nor answered to a Group Administrator or a User; a stale generation keeps what was typed, a value outside its range is refused with the range, and nothing is saved in part
f REC BR 1 DEV MN | U07 T10 | Five minutes after the last close no browser, process, directory or lease of the run is left
g MEA BR T FIX M | ARCH-02 ARCH-03 ARCH-04 ARCH-05 ARCH-06 ARCH-08 | The fixture measures with their fixed limits, run apart from any other load
""")
step("J09.07","LIVE","load","J09.01","SERVED MEMBERS5 QUIET","dev-core:X measure:X","work artifact","calls=80 human=15 hold=30","""
a MEA BR B AIO+APAC+DOCS MN | U07 T10 | Five distinct members with Docs, DP and Native API at the same time, measured as in the one-member run
b NEG BR 1 DEV MN | U07 U15 | No tenant, page, file or sign-in of one member is seen by another during it
""",skip="POS REC")
step("J09.08","LIVE","load","J09.07 J07.05","SERVED MEMBERS10 DESKTOPS QUIET","dev-core:X measure:X rdp:X","work desktop artifact","calls=120 human=40 hold=60","""
a MEA BR B AIO+APAC+DOCS+WIN MN | U07 FR-14 T10 NR-T07 RDP-FR-09 | Ten distinct members, mixed with desktops. Five members, ten Works or ten fixture sessions do not count here
b MEA RD 1 WIN MN | RW-07 RW-08 NR-T07 | Five and ten busy desktops with several accounts: CPU, memory, latency, no mixing
""",skip="POS NEG REC")
step("J09.02","LIVE","load","J09.08","SERVED STAGES MEMBERS10 DESKTOPS","stage-hosts:X measure:X","work desktop","calls=0 human=60 hold=1440","""
a MEA BR T DEV+WIN MN | ARCH-10 NR-T07 U07 | 24 hours of the 1, 5 and 10 member mix of web and Windows: no growth of memory, files or processes, no unexplained end
b REP BR 1 DEV MN | ARCH-10 U07 | During it real work is repeated with natural idle, expiry and reconnect; no keep-alive is added
c REC BR T DEV MN | ARCH-15 ARCH-10 | Everything is reclaimed after the end, spool and quota included
""",skip="POS NEG")
step("J09.03","TECH+LIVE","load","J08.05","SERVED QUIET","dev-core:X","work","calls=20 human=5","""
a REC BR 1 DEV MW | W8 U18 | An announced restart: Works, connections and sign-ins are taken over, old pages are gone and never another Work's
b REC BR T FIX M | ARCH-09 NR-T06 | A killed worker does not touch other members and is replaced within 10 seconds
c NEG NA T FIX M | API-T04 API-T03 | 48 at once over 1,000 calls: no identity crosses, nothing is sent twice
d NEG BR T FIX M | S07 | Full disk, damaged record and a late answer: told, nothing claimed as saved
e POS OP O DEV O | RESTART-01 | While making room no new call or sign-in starts, calls under way finish, and what would be lost is named by member, target and kind
""")
step("J09.04","TECH+LIVE","ops","J09.03","SERVED QUIET","dev-core:X","","calls=10 human=10 hold=40","""
b POS OP O DEV O | RESTART-02 ID-08 DG-01 | Upgrade with clients connected, rollback, upgrade again: connections, Works, registry and target sign-ins stay
c NEG OP O DEV O | DG-01 RESTART-02 | The deploy refuses while somebody signs in or a desktop is open, and names it. ALLOW_SESSION_LOSS is not used
d REC OP O FIX O | ID-05 RESTART-02 | Failed readiness, wrong key and damaged backup: the previous release serves again
e POS OP O DEV O | U08 | Backup, its manifest and the operator's own reading of the journal and health explain a fault without a secret in them
""")
step("J09.09","LIVE","ops","J00.01","SERVED FRESH_HOST","fresh-host:X","install","calls=14 human=15 hold=60","""
a POS OP O FRESH O | U01 S01 FR-13 | First installation on a clean Linux host by the written guide alone, up to the first result of a member
b NEG OP O FRESH O | U01 | A missing dependency, a wrong file mode and a port in use are named, and nothing half installed is left running
c REC OP O FRESH O | U01 | The host restarts: the service comes back by itself and the member goes on
""")
step("J09.10","LIVE","ops","J09.04","SERVED QUIET EDGE","dev-core:X","","calls=10 human=20 hold=10","""
a POS PO P DEV O | PH-T01 S01 | Network shows what is served and what is kept for later; another port is checked, tried, opened at the new address and kept there, and System Health and the audit say so
b NEG PO P DEV O | PH-T01 | A port of another program, a name that is none, a certificate for another name and one that has expired are refused before anything changes, each with what to do
c REC PO P DEV O | RESTART-02 | Nobody keeps the new address: the one of before is back by itself after the time that was told, also when the service was restarted meanwhile; Go back now does it at once
d POS MC B DEV M | U01 S01 T01 | After a change sign-in, OAuth metadata, consent, the MCP address and the sign-in links name one address; the client is told where Reach is now, connects there, and its Work goes on after the way back
e POS PO P DEV O | S01 | A certificate is made or uploaded, shown with its names and end, chosen and applied the same way; its key is never shown again
""")
step("J09.11","LIVE","ops","J09.10","SERVED QUIET RESTORE","dev-core:X","","calls=4 human=10","""
a POS PO P DEV O | PH-FR-05 ID-05 | A backup made in the Portal is checked and listed; restoring it brings applications back as they were, keeps accounts and teams as they are now, and the page comes back by itself
b NEG PO P DEV O | PH-T01 PH-T02 | Without the own password again, for a damaged backup and for a time under the limit nothing is restored, deleted or kept shorter
c REC PO P DEV O | ID-05 | The state from before the restore was kept and can be restored in turn
d POS PO P DEV O | PH-FR-05 ID-05 PH-T02 | A backup leaves as a file that opens with its passphrase only, comes back in as a backup, and nothing is restored by that; another file, a wrong passphrase and a damaged one are refused
e POS PO P DEV O | PH-FR-05 PH-T02 | An alert reaches the webhook that was set, a test too, and the record says what came of it; the address of the webhook is not shown again, and the support bundle holds no secret
f REC PO P FIX O | ID-05 PH-T02 | A backup that is tried is read and checked apart from the running server, and the running server is not changed; records of old changes to products that were set aside are deleted only from the time named, and a request of that time is refused afterwards, never sent again
g REC OP P FIX O | ID-05 | On a server without any state the downloaded file and its passphrase bring Reach back: no connection, sign-in or Work comes with it, every person but the one who brought it waits until they are let in one by one, and no change is sent a second time
""")
step("J09.05","TECH+LIVE","ops","J05.01","SERVED AIO APAC","dev-core:S","work","calls=16","""
a POS NA 1 AIO+APAC M | API-T06 S03 | The build of each product and its standing are shown through the public tools
b NEG NA 1 AIO/APAC M | BUILD-01 U06 S07 | An unknown or withdrawn build is refused with its digest and the browser still works there
c NEG OP T FIX O | BUILD-01 API-T05 API-T07 API-FR-05 API-FR-07 | A candidate build is read, never written; approval needs all four reads; nothing learned from traffic is run without review
""",skip="REC")
step("J09.06","LIVE","ops","J09.03 J08.05 J08.01","SERVED QUIET RESTORE TEAM","dev-core:X","member grant signin work","calls=40 human=15","""
a NEG MC 1 DEV Z | U15 U18 ID-05 | Ended before a backup is restored: connection, portal sign-in, Work, saved target sign-in, membership, role and replaced password. Each is tried at once and is refused
b NEG MC 1 DEV Z | ID-05 W8 | Each is tried again after a Core restart
c NEG MC 1 DEV Z | ID-08 | Each is tried again after upgrade and after rollback
d NEG MC 1 DEV Z | PH-T05 U08 | Each is tried again after a backup from before the ending was restored. The rule tested is the one of DECISIONS and REACH_OPERATIONS
e POS MC 1 DEV MN | U18 | What was not ended works after each of the four
f NEG OP O DEV O | ID-05 | An unreadable carried part is told as carried=false in the journal, and the operator ends it again
""",skip="REC")

# ------------------------------------------------------------------ J10 evidence and closing
step("J10.01","TECH+LIVE","evidence","J03.04 J07.03","SERVED AIO","dev-core:S","work artifact","calls=30 hold=5","""
a POS MC B AIO/APAC M | S12 FR-18 AL-09 | Kept and temporary artifacts: list, view, fetch in parts, same SHA-256
b REC MC 1 AIO/APAC M | AL-11 AL-07 | A kept artifact is there after site close and Core restart, and a downloaded file after its Work ended, for the same person in another Work; a temporary one is told as gone
c NEG MC 1 AIO/APAC MWN | U15 AL-06 AL-04 | A capture of another Work, anything of another member, an expired one and two reads at once: refused, each with its own word
d NEG MC T FIX M | AL-05 AL-08 AL-10 AL-12 AL-13 AL-14 ARCH-07 ARCH-15 | Quotas and pressure as in the store tests
e POS PO P DEV M | PH-FR-02 U08 | In the Portal: keep, download and delete own evidence; the digest shown equals the file
f NEG OP O DEV O | U08 FR-11 | Journal, metadata and exports of the run searched for the canary values: none
""")
step("J10.02","LIVE","evidence","J03.02 J03.03 J05.07 J07.04 J08.05","SERVED","dev-core:S","","calls=20 human=5","""
a POS MC B DEV M | U08 FR-11 S06 | work_list, Sessions and /health agree: no Work, browser, desktop or artifact of the run is left open
b EVD OP O DEV O | U08 U19 S12 | The register of what the run created is closed item by item with a read-back
c POS PO P DEV M | U08 | A member leaves: own connections, sign-ins and evidence ended by themselves, as the guide says
d EVD MC B DEV M | S03 S15 PH-T06 | Every tool, page, action and command seen in the run is set against the inventory; what is missing on either side is a finding
""",skip="NEG REC")
step("J10.03","TECH","tech","","","ci:X","","calls=0 hold=91","""
a POS OP T FIX O | T-DET NR-T08 C43 ARCH-13 | The full regression and required CI on the exact candidate, no test skipped or loosened
b REP OP T FIX O | T-DET | Timing tests alone and under the stated load; redesigned ones 30 times
c POS PO T FIX M | PH-T01 | Foundation conformance and every Portal page and refusal against its schema
""",skip="NEG REC")
step("J10.04","LIVE","evidence","J10.02 J10.03","SERVED","dev-core:S","","calls=0 human=10","""
a EVD OP O DEV O | S01 U01 ARCH-13 | Surface Reconciliation and Full User E2E on one unchanged commit that contains these contracts, each acted and audited by the runtime of the execution profile (now ChatGPT)
b EVD OP O DEV O | PH-T06 | Findings frozen first, repaired as one batch, affected cells again, then one complete new run
""",skip="POS NEG REC")

# ------------------------------------------------------------------ later compatibility
step("FUT.01","DEFERRED","later","","","","","calls=0","""
a POS BR 1 OTHER M | T13 PH-T07 | A second application with a foreign identity provider; later credential providers only after their own approval
""",skip="NEG REC")
step("FUT.02","DEFERRED","later","","","","work","calls=30 human=3","""
a POS BR 1 GMAIL M | T13 FR-12 | Find one permitted test mail by sender, date and word, read the thread and fetch the attachment with its digest
b NEG BR 1 GMAIL M | T13 | A draft is prepared and read back; nothing is sent, no other mail is opened
""",skip="REC")
step("FUT.03","DEFERRED","later","","","","work","calls=30 human=3","""
a POS BR 1 SALESFORCE M | T13 FR-26 | Account and opportunity status from an approved sandbox: search, filter, compare, report download
b NEG BR 1 SALESFORCE M | T13 | Double matches and missing rights are told; no record is changed
""",skip="REC")
step("FUT.04","DEFERRED","later","","","","work","calls=50 human=5","""
a POS BR 1 ITLAB+DOCS M | T13 FR-12 FR-03 | Ticket, asset, EDR alert and vendor document put together in one Work, each statement with its source
b NEG BR 1 ITLAB M | T13 | Evidence is attached to an own draft only; nothing is assigned, published or executed
""",skip="REC")

# ------------------------------------------------------------------ the two release gates, clause by clause
# Every phrase has to stand in the gate's own text, and nothing but joining words may be left of the text without a phrase.
CLAUSES = {
"U01": [("Central service install/start", "J00.01-a J09.09-a"), ("connect client", "J00.02-b"), ("native login", "J01.05-a"), ("discovery without API key", "J00.02-b"),
        ("logout/expiry/restart", "J08.05-a J02.06-a J09.03-a"), ("legitimate reauthentication", "J01.04-e J01.08-d")],
"U02": [("Investigate DP system/sensor/connector", "J03.03-a J06.01-a"), ("security events", "J03.02-a J05.01-a"), ("same scoped UI result", "J03.02-f J05.01-a"), ("empty/invalid search recovery", "J03.02-e J05.01-e")],
"U03": [("reversible run-owned lab setting", "J06.01-d"), ("native readback/restoration", "J06.01-d J05.04-b"), ("read-only denied and state unchanged", "J06.01-e"), ("native scope", "J06.01-e")],
"U04": [("representative supported data/detection/case/parser/IDS operations", "J04.02-a J04.04-a J05.04-b J06.01-a J06.02-a"), ("actual results", "J04.04-c J05.04-a"), ("invalid artifact", "J05.03-b"), ("cleanup", "J04.04-f J04.02-e")],
"U05": [("no repeat ordinary-task approval", "J02.02-a J08.02-b"), ("existing applicable confirmation/cancel/expiry/replay/wrong target", "J01.07-a J02.02-c J04.05-a J05.04-d"), ("AI cannot self-approve", "J04.05-b J01.05-b")],
"U06": [("Invalid/unregistered optional API operation", "J00.03-e J04.01-e"), ("unauthorized target", "J02.01-c J01.06-d"), ("untrusted input rejected", "J02.04-d"), ("correct errors", "J00.03-d"), ("Public browsing is not an unregistered API operation", "J00.02-c")],
"U07": [("Ten authorized simultaneous users", "J09.08-a"), ("same/mixed contexts", "J08.03-a J08.03-f"), ("roles/tenants", "J08.03-a J08.01-c"), ("isolated browser/API/artifacts", "J08.04-a J05.05-b J08.04-e"), ("valid session/expiry", "J09.02-b"),
        ("saturation/recovery", "J09.01-e"), ("restart", "J09.03-a"), ("resource measurement", "J09.07-a J09.08-a"), ("cleanup", "J09.01-f")],
"U08": [("Authorized diagnostics show result/failure/decision metadata", "J09.04-e J08.01-e"), ("without secrets", "J10.01-f"), ("cleanup/offboarding", "J10.02-b J10.02-c")],
"U09": [("run-owned ATH definition", "J04.03-a"), ("query/correlation", "J04.02-a J04.03-d J04.03-f"), ("conditions/schedule/options", "J04.03-a J04.03-b"), ("saved and approved test result", "J04.04-b J04.04-c"), ("native scope", "J04.05-b"), ("cleanup", "J04.03-g J04.04-f")],
"U10": [("run-owned dashboard", "J06.04-a"), ("charts/widgets/layout", "J06.04-a"), ("saved configuration", "J06.04-a J06.04-b"), ("native render", "J06.04-c"), ("native scope", "J06.01-e"), ("cleanup", "J06.04-d")],
"U11": [("run-owned sensor profile supported HOME/EXTERNAL modes/CIDR", "J06.02-a"), ("saved/applied verification", "J06.02-c"), ("native denial/restoration", "J06.02-b J06.02-d J06.01-e")],
"U12": [("Private IP Enrichment/Custom Geo", "J06.03-a"), ("saved state", "J06.03-a"), ("available event effects", "J06.03-a"), ("native denial/cleanup", "J06.03-b J06.03-c"), ("built-in GeoIP only as supported", "J06.03-c")],
"U13": [("audit lab against secret-free customer YAML/JSON", "J06.01-b"), ("authorized supported changes", "J06.01-d"), ("saved/applied/observed propagation", "J06.01-c J06.01-d"), ("unsupported or blocked results", "J06.01-b J06.01-e"), ("cleanup", "J06.01-d")],
"U14": [("owner-requested DP report", "J03.02-a J03.03-a"), ("actual browser navigation", "J03.02-a"), ("matching Alert/Case/detail/Timeline", "J03.02-a J03.02-f"), ("targeted faithful captures", "J03.02-b"),
        ("original PNG in PPTX and DOCX", "J03.02-c"), ("verify rendered readability", "J03.02-c J03.01-c"), ("embedded media SHA-256 in both ChatGPT and Claude", "J03.02-c"), ("No API substitution", "J03.02-d"), ("gateway report engine", "J10.02-d")],
"U15": [("Independent sessions", "J08.04-c J08.05-e"), ("role/tenant isolation", "J08.01-c J08.03-a"), ("stale references", "J02.02-d J08.04-a"), ("prohibited mutation", "J04.05-b J08.01-c"), ("destination/auth handling", "J02.01-c J01.02-c"),
        ("foreign artifact denial", "J10.01-c J08.04-a"), ("expiry/logout/cleanup", "J08.05-a J01.04-b J10.02-a")],
"U16": [("actual Docs and DP within one workspace", "J03.04-a"), ("Docs question/report", "J03.01-a"), ("DP report", "J03.03-a"), ("registry and public access as applicable", "J01.01-a J02.01-a"), ("correct site/page routing", "J03.04-c"), ("no core product exception", "J02.01-d")],
"U17": [("Temporary native login/MFA/SSO as applicable", "J01.05-a"), ("explicit initial hand-back", "J01.05-a"), ("ordered input and viewer closure", "J01.05-a J01.05-b"), ("same AI-exclusive context", "J01.05-a J01.05-b"), ("stop/revoke", "J08.05-d J07.01-f"), ("native reauthentication only when needed", "J01.05-c J01.06-a")],
"U18": [("Actual disconnect/reconnect", "J01.03-b"), ("switch", "J01.02-d J03.04-a"), ("durable site registration", "J01.01-g"), ("supported profile restore", "J02.06-d"), ("verify native expiry/logout", "J02.06-a J08.05-b"), ("cleanup", "J10.02-a")],
"U19": [("original file download/materialization", "J02.05-a J03.01-b"), ("client evidence", "J02.05-a J10.02-b"), ("authorized upload with native readback when supported", "J02.05-b"), ("Both actual clients", "J02.05-a J02.05-b")],
"S01": [("Central Linux start/config", "J00.01-a J09.09-a"), ("real ChatGPT/Claude connection", "J00.02-b"), ("health/version/discovery", "J00.01-b J00.02-b")],
"S02": [("Native login/MFA/SSO where required", "J01.05-a"), ("status", "J01.08-a"), ("expiry/relogin/logout", "J01.04-e J08.05-a J02.06-a"), ("human-only credentials", "J01.05-b")],
"S03": [("Actual tool/schema discovery", "J00.03-a J00.03-b"), ("search/describe/execute supported operations", "J00.03-g J00.03-c J00.03-e J09.05-a"), ("pagination/limits", "J05.01-d J02.04-a"), ("invalid inputs", "J00.03-d")],
"S04": [("Existing supported system/sensor/connector/data/detection/events/cases/parser/IDS operations", "J06.01-a J06.05-a J04.01-a J05.01-a J06.02-a"), ("native role/scope/results", "J01.06-d J05.01-e J05.04-a")],
"S05": [("Ordinary changes without invented approval", "J02.02-a"), ("existing applicable high-risk confirmation/cancel/expiry", "J01.08-b J01.07-a"), ("denied actions", "J04.05-b J06.01-e J05.04-d")],
"S06": [("Central admission", "J01.03-d"), ("ten-user independent same/mixed-site contexts", "J09.08-a J08.03-f"), ("registry/profile/active lifecycle", "J01.01-b J10.02-a"), ("capacity", "J09.01-e"), ("cleanup", "J09.01-f")],
"S07": [("Timeout", "J02.06-b J09.03-d"), ("stale reference", "J02.02-d"), ("outcome accuracy", "J02.06-c"), ("version mismatch", "J09.05-b"), ("error recovery", "J02.06-a"), ("no misleading success", "J02.06-c J04.05-c")],
"S08": [("Supported ATH/custom dashboard configuration", "J04.03-a J06.04-a"), ("readback/render", "J04.02-a J06.04-c"), ("cleanup", "J04.03-g J06.04-d")],
"S09": [("Supported IDS HOME/EXTERNAL CIDR", "J06.02-a"), ("Private IP Enrichment", "J06.03-a"), ("Custom Geo", "J06.03-a"), ("available GeoIP settings", "J06.03-c"), ("saved/applied scope", "J06.02-c J06.03-a")],
"S10": [("Supported post-install configuration", "J06.01-c"), ("native prerequisites", "J06.01-c"), ("saved/applied state", "J06.01-c J06.01-d"), ("diagnostics", "J06.01-c J00.01-e")],
"S11": [("Hybrid semantic/visual/coordinate interaction", "J02.02-b J02.03-c"), ("adaptive observation", "J02.03-a"), ("geometry", "J02.03-c J06.04-a"), ("ready/outcome", "J02.06-b J02.06-c"), ("targeted genuine native-resolution capture", "J03.02-b J03.04-b")],
"S12": [("Actual client original files/PNG", "J02.05-a J07.03-c"), ("metadata", "J10.01-a J02.04-c"), ("ownership", "J10.01-c"), ("expiry", "J10.01-c J10.01-b"), ("cleanup", "J10.02-b"), ("not preview-only", "J03.02-c")],
"S13": [("Docs/DP multi-site workflow", "J03.04-a"), ("durable batch registry", "J01.01-b J01.01-g"), ("unregistered public access within service scope", "J02.01-a"), ("target routing", "J03.04-c"), ("independent auth", "J01.02-d"),
        ("Broader external-IdP/non-Stellar qualification follows as compatibility scope", "FUT.01-a")],
"S14": [("Temporary human login", "J01.05-a"), ("explicit initial hand-back", "J01.05-a"), ("ordered input drain", "J01.05-b"), ("viewer closure", "J01.05-a"), ("AI-exclusive browser", "J01.05-b"), ("stop/revoke", "J08.05-d J01.05-e"), ("required reauthentication", "J01.05-f J01.07-d")],
"S15": [("Chromium-native transport", "J02.01-b J03.01-b"), ("ordinary file transfer", "J02.05-a J02.05-b"), ("actual client owns report generation", "J03.01-a J03.02-a J10.02-d")],
}

# ------------------------------------------------------------------ what the source offers -> where it is used and checked
TOOL_ROUTE = {
"auth_status": "J01.02-c J02.06-d", "authenticate": "J01.07-d", "logout": "J08.05-a J08.05-b",
"work_open": "J00.02-c J08.03-a", "work_list": "J08.04-c J10.02-a", "work_close": "J08.04-c J08.05-a",
"site_list": "J01.01-b", "site_add": "J01.01-b", "site_update": "J01.08-a", "site_remove": "J01.08-a", "site_login": "J01.05-a", "site_close": "J08.05-a", "site_request_control": "J01.05-e",
"browser_snapshot": "J02.03-a", "browser_observe": "J02.03-a J02.04-a", "browser_inspect_ref": "J02.03-b", "browser_act_ref": "J02.02-a J02.02-b", "browser_act_point": "J02.03-c",
"browser_navigate": "J02.01-a", "browser_ready": "J02.06-b", "browser_dialog": "J02.06-b", "browser_preview": "J02.03-c", "browser_scroll": "J02.02-b", "browser_capture": "J03.04-b", "browser_batch": "J02.02-a",
"artifact_fetch": "J02.05-a J10.01-a", "artifact_view": "J10.01-a", "artifact_list": "J10.01-a J08.04-e", "artifact_retain": "J10.01-b", "file_put": "J02.05-b J02.05-c",
"desktop_list": "J07.01-a", "desktop_login": "J07.01-a", "desktop_close": "J07.04-a J07.05-c",
"native_preview_query": "J04.01-c J04.02-d", "execute_operation": "J05.01-a J00.03-e",
}
# In the frozen contract, offered by no served profile. A test that needs one of them live cannot be run.
CONTRACT_ONLY_TOOLS = {"search_operations", "describe_operation", "native_inspect_object", "native_search_events", "native_count_events", "native_post_install_audit"}
CONTRACT_ONLY_CHECK = "J00.03-c J06.01-f"

# tool.field -> {assertions: values}; every listed value of these fields has to be here
FACETS = {
"browser_observe.view": {"J02.01-a": "overview compact", "J02.03-a": "interactive region target", "J02.03-e": "rows", "J02.04-a": "text", "J03.01-a": "content"},
"browser_act_ref.kind": {"J02.02-a": "open select fill type click check choose slide wait", "J02.02-b": "hover scroll press drag dblclick contextclick", "J02.05-a": "download", "J02.05-b": "upload"},
**{tool + ".then_observe.view": {"J02.02-a": "interactive compact content", "J02.03-e": "rows", "J07.02-f": "preview changes"} for tool in ("browser_act_ref", "browser_act_point", "browser_navigate", "browser_scroll", "browser_batch")},
"browser_act_ref.key": {"J02.02-b": "Enter Escape Tab ArrowDown ArrowUp ArrowLeft ArrowRight Space Backspace Delete Home End PageDown PageUp"},
"browser_act_ref.modifiers": {"J02.02-b": "Control Shift Alt Meta"},
"browser_act_point.kind": {"J02.03-c": "click hover dblclick contextclick", "J06.04-a": "drag"},
"browser_scroll.edge": {"J02.02-b": "start end"},
"browser_dialog.action": {"J02.06-b": "accept dismiss status"},
"browser_capture.kind": {"J03.04-b": "viewport element region full_page tile"},
"browser_capture.resolution": {"J03.04-b": "fhd qhd uhd"},
"browser_batch.steps.op": {"J02.02-a": "observe act_ref navigate ready capture act_target", "J02.02-b": "scroll", "J02.03-c": "act_point"},
"browser_ready.level": {"J02.06-b": "document rendering app_data task_semantic"},
"native_preview_query.kind": {"J04.02-d": "saved_query", "J04.01-c": "ath"},
"site_login.kind": {"J01.05-a": "dp", "J02.02-a": "generic"},
"logout.all_work_sessions": {"J08.05-b": "True"},
}
OPERATION_ROUTE = {
"work.tenant.verify": "J01.06-a J05.05-c", "work.tenant.lookup": "J01.06-f", "work.tenant.list": "J01.06-f", "work.tenant.current": "J01.06-f", "ath.inventory": "J04.01-b", "ath.detail": "J04.01-b", "ath.lifecycle": "J04.01-b J04.04-b", "query.inventory": "J04.01-b", "query.detail": "J04.01-b", "alert_type.inventory": "J04.01-b", "ath.create.plan": "J04.03-a", "ath.create": "J04.03-a",
"change.plan": "J04.02-a J04.05-a", "change.apply": "J04.02-a J04.05-a", "soc.case.list": "J05.01-d", "soc.case.inventory": "J05.01-a", "soc.alert.list": "J05.01-a", "soc.alert.detail": "J05.01-a", "soc.case.evidence": "J05.02-a",
"soc.analysis.admit": "J05.03-a", "soc.case.comment.plan": "J05.04-a J05.04-f", "soc.case.comment.write": "J05.04-a J05.05-a", "soc.original_reference": "J05.02-a",
}
CHANGE_ROUTE = {
"ath.edit": "J04.03-b", "ath.enable": "J04.03-b", "ath.disable": "J04.03-b", "ath.clone": "J04.03-b J04.03-c", "ath.delete": "J04.03-g", "ath.run": "J04.04-b",
"query.create": "J04.02-a", "query.edit": "J04.02-a", "query.clone": "J04.02-a", "query.delete": "J04.02-e J04.02-c", "case.tags": "J05.04-b", "alert.status": "J05.04-b", "alert.tag": "J05.04-b",
"alert_type.create": "J04.04-a", "alert_type.delete": "J04.04-f J04.04-e",
}
PORTAL_PAGES = {
"overview": "J01.01-a", "applications": "J01.01-b", "clients": "J01.03-c", "sessions": "J10.02-a", "files": "J10.01-e", "sign-ins": "J01.04-b", "workspace-status": "J01.01-a", "admin": "J08.07-b",
"team": "J08.02-a", "password": "J08.01-a", "factor": "J08.07-f", "login": "J00.02-a", "public": "J00.02-a", "docs": "J00.02-a",
"administration/users": "J08.01-a J08.01-b", "administration/groups": "J08.02-a J08.01-b", "administration/password": "J08.07-c", "administration/mfa": "J08.07-f", "administration/sessions": "J08.07-c", "administration/timezone": "J08.07-c J08.07-d", "administration/audit": "J08.07-d", "administration/capacity": "J09.01-c J09.01-d", "administration/operating": "J07.07-g J07.07-h J07.07-i J09.01-h J09.01-i", "administration/health": "J08.07-d",
"administration/network": "J09.10-a J09.10-c", "administration/desktop-networks": "J07.07-c J07.07-b", "administration/application-access": "J01.09-c J01.09-b", "administration/https": "J09.10-e", "administration/backup": "J09.11-a", "administration/retention": "J09.11-b",
}
PORTAL_ACTIONS = {
"revoke": "J01.03-c", "name": "J01.03-g", "end": "J08.05-d", "login": "J07.01-a", "desktop": "J07.01-f", "delete": "J10.01-e", "retain": "J10.01-e", "acquire": "J05.07-a J10.01-e",
"signin_end": "J01.04-b", "signin_end_all": "J01.04-b", "workspace_erase": "J01.08-c",
"groups/disconnect": "J08.01-b", "groups/end-work": "J08.01-b", "groups/capability": "J08.02-e J08.02-a",
"applications/add": "J01.01-b", "applications/change": "J01.08-a", "applications/test": "J01.08-e",
"site:update": "J01.08-a", "site:remove": "J01.08-a", "site:test": "J01.08-e", "site:disconnect": "J01.08-a", "site:close": "J01.08-a", "site:login": "J01.08-a",
}
# Each area of the JSON interface of Administration that is read, and each change that is sent to it.
ADMIN_API = {
"read password": "J08.07-c", "read users": "J08.01-a", "read groups": "J08.02-a", "read sessions": "J08.07-c", "read audit": "J08.07-d", "read timezone": "J08.07-c", "read mfa": "J08.07-f",
"read desktops": "J07.07-a J07.07-b", "read desktop-networks": "J07.07-c J07.07-b", "read network": "J09.10-a", "read retention": "J09.11-b", "read backup": "J09.11-a", "read capacity": "J09.01-c J09.01-d", "read operating": "J07.07-g J09.01-h J09.01-i", "read health": "J08.07-d", "read alerts": "J09.11-e",
"write password": "J08.07-c", "write confirm": "J09.11-b", "write users/preview": "J08.01-a", "write users/apply": "J08.01-a J08.01-b", "write groups/create": "J08.02-a", "write groups/delete": "J08.02-a",
"write groups/capability": "J08.02-e J08.02-a", "write groups/end-work": "J08.01-b", "write groups/disconnect": "J08.01-b",
"write applications/add": "J01.01-b", "write applications/change": "J01.08-a", "write applications/test": "J01.08-e",
"write desktops/check": "J07.07-a", "write desktops/add": "J07.07-a J07.07-b", "write desktops/change": "J07.07-a", "write desktops/delete": "J07.07-a", "write desktops/test": "J07.07-a",
"write desktop-networks/add": "J07.07-c J07.07-e", "write desktop-networks/change": "J07.07-c", "write desktop-networks/remove": "J07.07-c J07.07-f",
"write desktop-networks/preview-add": "J07.07-e", "write desktop-networks/preview-change": "J07.07-c", "write desktop-networks/preview-remove": "J07.07-c",
"read application-access": "J01.09-c J01.09-b", "read former-applications": "J08.01-b", "write application-access/look": "J01.09-a J01.09-g", "write application-access/approve": "J01.09-a J01.09-g", "write application-access/withdraw": "J01.09-c",
"write application-access/add-network": "J01.09-a J01.09-e", "write application-access/change-network": "J01.09-c", "write application-access/remove-network": "J01.09-c J01.09-f",
"write application-access/add-name": "J01.09-a J01.09-e", "write application-access/remove-name": "J01.09-c", "write application-access/every-name": "J01.09-c",
"write application-access/preview-add-network": "J01.09-e", "write application-access/preview-change-network": "J01.09-c", "write application-access/preview-remove-network": "J01.09-c",
"write application-access/preview-add-name": "J01.09-a", "write application-access/preview-remove-name": "J01.09-c", "write application-access/preview-every-name": "J01.09-c",
"write application-access/preview-approve": "J01.09-a", "write application-access/preview-withdraw": "J01.09-c",
"write network/preview": "J09.10-a J09.10-b", "write network/save": "J09.10-a", "write network/apply": "J09.10-a", "write network/confirm": "J09.10-a J09.10-d", "write network/restore": "J09.10-c", "write network/forget": "J09.10-d",
"write network/import": "J09.10-e", "write network/make": "J09.10-e", "write network/issue": "J09.10-e", "write network/renew": "J09.10-e",
"write backup/create": "J09.11-a", "write backup/delete": "J09.11-b", "write backup/restore": "J09.11-a J09.11-c", "write backup/export": "J09.11-d", "write backup/upload": "J09.11-d", "write backup/import": "J09.11-d", "write backup/trial": "J09.11-f", "write backup/review": "J09.11-g", "write retention/archive": "J09.11-f",
"write capacity/preview": "J09.01-c J09.01-d", "write capacity/save": "J09.01-c J09.01-d", "write operating/preview": "J07.07-g J09.01-h", "write operating/save": "J07.07-g J07.07-h J09.01-h J09.01-i", "write operating/release": "J07.07-i", "write retention/save": "J09.11-b", "write retention/run": "J09.11-b", "write alerts/save": "J09.11-e", "write alerts/test": "J09.11-e", "write support/make": "J09.11-e",
"write sessions/revoke": "J08.07-c", "write timezone": "J08.07-c", "write mfa/start": "J08.07-f", "write mfa/confirm": "J08.07-f", "write mfa/reset": "J08.07-g",
}
OPERATOR_COMMANDS = {
"check-config": "J00.01-a J00.01-c", "backup-state": "J09.04-e", "recover": "J09.11-g", "restore-state": "J09.06-d", "migrate-state": "J09.09-a", "provision-native-history": "J04.05-b", "check-native-history": "J04.05-b", "check-restrictions": "J09.06-c",
"native-builds list": "J09.05-a", "native-builds candidate": "J09.05-c", "native-builds approve": "J09.05-c", "native-builds withdraw": "J09.05-b", "team list": "J08.01-b", "account list": "J08.01-b", "account create": "J08.01-a", "account grant-admin": "J08.07-b", "account reset-password": "J08.01-b", "account reset-mfa": "J08.07-g", "edge.sh": "J09.10-a", "team bootstrap": "J08.01-a",
"native-writes": "J04.05-g J04.05-h", "deploy.sh": "J09.04-b", "deploy-core.sh": "J09.04-b J09.04-c", "rollback-core.sh": "J09.04-b", "provision-native-history.sh": "J04.05-b",
}
CONFIG_KEYS = {
"J00.01-a": "listen origin state_dir state_startup state_key_file members_file node worker_script worker_manifest_sha256 openssl owner redirects headed",
"J00.01-e": "native_reads native_write_tenants native_change_actions native_uncertain_per_person work_binding rdp", "J09.05-b": "native_builds_file", "J02.01-c": "network", "J02.06-d": "idle_ms session_state",
"J09.01-e": "max_workers member_workers member_contexts", "J03.04-a": "member_sites", "J08.04-c": "work_sessions work_idle_ms", "J01.03-d": "max_grants_per_member", "J08.03-e": "work_audit", "J00.02-b": "client_metadata", "J09.10-a": "edge",
}

# ------------------------------------------------------------------ what the acting person is told (no tool names, no expected answers)
GOALS = {
"J00.01": "운영자: 승인된 후보를 설치하고, 지금 돌아가는 것이 정말 그 후보인지 확인해 주세요.",
"J00.02": "처음 온 회원: 안내 주소 하나만 받았습니다. 가입한 뒤 쓰던 AI를 연결하고, 공개 웹에서 궁금한 것을 하나 알아보세요.",
"J00.03": "회원: 이 연결로 무엇을 할 수 있는지, 화면과 도구에 무엇이 있는지 빠짐없이 적어 주세요.",
"J01.01": "회원: 업무에 쓰는 웹 앱과 DP 여러 개를 포털에 등록하고 정리해 주세요. 휴대폰으로도 해 보세요.",
"J01.02": "회원: 같은 주소에 업무 계정과 시험 계정이 따로 있습니다. 둘 다 등록해 번갈아 쓰세요.",
"J01.03": "회원: ChatGPT와 Claude를 모두 연결해 각각 일을 시키고, 하나는 연결을 끊으세요.",
"J01.04": "회원: 회사 PC, 집 PC, 휴대폰에서 포털을 쓰다가 필요 없는 로그인을 정리하세요.",
"J01.05": "회원: AI에게 로그인이 필요한 사이트의 일을 맡기고, 로그인만 직접 해 주세요.",
"J01.06": "분석가: DP에 한 번 로그인한 뒤 화면 작업과 데이터 조회를 섞어서 시키세요.",
"J01.07": "회원: 로그인하다가 그만두거나 늦거나 틀린 상황에서 다시 제대로 들어가 보세요.",
"J01.08": "회원: 등록한 앱을 고치고, 연결을 시험하고, 끊고, 마지막에는 열린 것과 저장된 것을 모두 지우세요.",
"J01.09": "관리자: 사설망에 있고 인증서를 직접 만든 업무 서버를 등록하세요. 막히는 곳마다 화면이 이끄는 대로 허용하고, 끝나면 다시 거두어 보세요.",
"J02.01": "회원: 공개 웹 여러 곳을 찾아 기술 질문에 답하고 근거를 달아 주세요.",
"J02.02": "업무 담당자: 업무 웹 앱에서 기록 하나를 찾아 고치고 저장한 뒤 원래대로 돌려놓으세요.",
"J02.03": "회원: 아주 긴 표와 차트가 있는 화면에서 원하는 항목을 찾아 주세요.",
"J02.04": "회원: 웹에 있는 데이터 파일과 문서의 내용을 그대로 읽어 정리해 주세요.",
"J02.05": "업무 담당자: 업무 앱에서 파일을 받고, 새 파일을 올려 주세요.",
"J02.06": "회원: 일하는 도중 로그인이 끊기거나 화면이 멈춰도 끝까지 마무리해 주세요.",
"J03.01": "docs/A4_E2E_REQUESTS.md E2E-01의 요청문을 그대로 전달",
"J03.02": "docs/A4_E2E_REQUESTS.md E2E-02의 요청문을 그대로 전달",
"J03.03": "docs/A4_E2E_REQUESTS.md E2E-03의 요청문을 그대로 전달",
"J03.04": "고객 지원 담당자: DP에서 보이는 문제를 공식 문서와 대조해 원인과 조치를 한 문서로 써 주세요.",
"J04.01": "탐지 엔지니어: 지금 탐지하지 못하는 행위가 무엇인지 데이터로 확인하고 규칙 초안을 만들 근거를 모으세요.",
"J04.02": "탐지 엔지니어: 시험 테넌트에 조회 조건을 저장하고 고친 뒤 과거 데이터로 확인하세요.",
"J04.03": "탐지 엔지니어: 그 조건으로 탐지 규칙을 만들고, 너무 시끄러우면 다듬으세요.",
"J04.04": "탐지 엔지니어: 규칙을 한 번 실제로 돌려 경보가 정말 그 규칙에서 나왔는지 증명하고 치우세요.",
"J04.05": "탐지 엔지니어: 변경이 거절되거나 결과를 모를 때 중복 없이 정리하세요.",
"J05.01": "SOC 분석가: 오늘 볼 사건 하나와 단독 경보 하나를 골라 관련 경보를 모두 모으세요.",
"J05.02": "SOC 분석가: 판단에 필요한 원본 기록과 주변 증거를 모으고, 못 구한 것은 못 구했다고 적으세요.",
"J05.03": "SOC 분석가: 경보마다 판정과 근거를 쓰고 사건 전체를 보고서로 정리하세요.",
"J05.04": "SOC 분석가: 승인된 사건에 분석 댓글을 남기고 태그와 상태를 바꾸세요.",
"J05.05": "SOC 분석가: 사건 두 개를 동시에 분석하고, 도중에 끊긴 댓글이 어떻게 되었는지 밝히세요.",
"J05.06": "SOC 분석가: 같은 사건을 화면만으로, 그리고 데이터 조회를 섞어서 조사하고 차이를 알려 주세요.",
"J05.07": "다음 근무자: 앞 사람이 남긴 증거를 이어받아 다른 AI로 보고서를 끝내세요.",
"J06.01": "플랫폼 운영자: 고객이 준 설정표와 실제 제품을 비교하고, 승인된 설정 하나만 바꿨다가 되돌리세요.",
"J06.02": "플랫폼 운영자: 시험용 센서 프로필의 내부망과 외부망 범위를 설정하세요.",
"J06.03": "플랫폼 운영자: 사설 대역 이름과 사용자 지정 위치를 추가하고 되돌리세요.",
"J06.04": "플랫폼 운영자: 교대용 대시보드를 새로 만들고 배치한 뒤 지우세요.",
"J06.05": "플랫폼 운영자: 감시 목록, 탐지 프로필, 필터와 자동 분류 설정이 어떻게 되어 있는지 점검하세요.",
"J07.01": "Windows 사용자: AI에게 시험용 PC의 일을 맡기고, 로그인만 직접 해 주세요.",
"J07.07": "관리자: 새 Windows PC를 등록해 동료에게 주고, 누군가 쓰고 있는 동안 허용 네트워크를 바꿔 보세요.",
"J07.02": "Windows 사용자: 메모장에서 한글과 영문이 섞인 글을 쓰고, 찾아 고치세요.",
"J07.03": "Windows 사용자: 화면 크기와 배율을 바꿔 가며 캡처하고 보고서에 넣으세요.",
"J07.04": "Windows 사용자: 자리를 비웠다가 돌아와 일을 이어 가세요.",
"J07.06": "Windows 사용자: 회선이 나쁜 곳에서도 일을 끝내세요.",
"J05.08": "SOC 분석가: 클라우드 AI 없이, 사내 모델로 사건 하나와 단독 경보 하나를 분석하세요.",
"J09.07": "팀 다섯 명: 각자 평소 업무를 동시에 하세요.",
"J09.08": "팀 열 명: 웹, 데이터 조회, Windows 업무를 섞어 동시에 하세요.",
"J09.09": "운영자: 안내서만 보고 새 서버에 처음부터 설치하세요.",
"J07.05": "Windows 사용자: 다른 작업이 같은 PC를 쓰려 할 때 서로 방해하지 않는지 보세요.",
"J08.01": "팀 관리자: 새 팀원의 계정을 만들고 역할과 쓸 수 있는 기능을 바꾸고, 떠난 사람의 접근을 막으세요.",
"J08.02": "팀 관리자: 팀이 쓸 수 있는 기능을 하나씩 끄고 켜 보세요.",
"J08.03": "분석가: 채팅 두 개에서 서로 다른 고객을 동시에 조사하세요.",
"J08.04": "분석가: 한 채팅이 다른 채팅의 화면이나 파일을 쓰려 하면 어떻게 되는지 보세요.",
"J08.05": "회원: 작업 끝내기, 사이트 로그아웃, 포털 로그아웃, 연결 끊기를 하나씩 해 보고 무엇이 남는지 확인하세요.",
"J08.06": "분석가: 같은 계정으로 두 작업을 열었을 때 고객 선택이 서로 옮겨 가는지 먼저 확인하세요.",
"J08.07": "회원과 관리자: 예전 코드로 쓰던 계정을 비밀번호로 바꾸고, 각자 자기 관리 화면에서 할 수 있는 일을 해 보세요.",
"J09.01": "회원 한 명: 평소 업무를 하세요. 그다음에는 작업을 둘, 다섯, 열 개로 늘리세요.",
"J09.02": "팀 전체: 하루 동안 평소처럼 쓰세요.",
"J09.03": "운영자: 사람들이 쓰는 중에 서비스를 다시 시작하고 장애를 복구하세요.",
"J09.04": "운영자: 사람들이 연결된 채로 업그레이드하고, 되돌리고, 다시 올리세요.",
"J09.05": "운영자: 제품이 업데이트된 뒤 조회 기능을 다시 써도 되는지 확인하고 승인하세요.",
"J09.06": "운영자: 접근을 끊은 사람이 재시작이나 백업 복원 뒤에 다시 들어올 수 있는지 확인하세요.",
"J09.10": "서버 관리자: Reach의 주소, 포트, 인증서를 바꿔 보고 원래대로 되돌리세요.",
"J09.11": "서버 관리자: 화면에서 백업하고, 무언가를 바꾼 뒤 백업으로 되돌리세요.",
"J10.01": "회원: 모아 둔 증거를 다시 꺼내 받고, 필요 없는 것은 지우세요.",
"J10.02": "모두: 시작한 일을 모두 닫고 남은 것이 없는지 확인하세요.",
"J10.03": "검증 담당: 후보의 전체 회귀와 필수 CI를 돌리세요.",
"J10.04": "검증 담당: 두 출시 관문을 같은 커밋에서 처음부터 끝까지 다시 확인하세요.",
"FUT.01": "후속: 다른 회사 로그인으로 들어가는 앱을 써 보세요.",
"FUT.02": "후속: 시험용 메일함에서 메일 하나와 첨부를 찾고 답장 초안만 쓰세요.",
"FUT.03": "후속: 시험용 CRM에서 고객 현황을 요약하세요.",
"FUT.04": "후속: 티켓, 자산, EDR, 문서를 묶어 조치안을 쓰세요.",
}

# Gates that the cells below them cannot settle, whatever the cells say. The ledger never reports them as PASS.
OPEN_GATES = {
"SOC-T05": "GAP: no write contract for the native Summary, Verdict and Key Findings is known; a comment or a tag does not count",
"API-T07": "LATER: automatic read learning is a later milestone", "PH-T07": "LATER: future credential providers", "T13": "LATER: compatibility follow-up",
}

# What decides a measurement. The number has to be given under this name and has to hold; a run cannot call it a PASS otherwise.
LIMITS = {
"J02.03-f": {"observe_p50_ms": ("<=", 500)},
"J07.03-e": {"frame_bytes_through_node": ("<=", 0), "sha256_match_pct": (">=", 100)},
"J09.01-g": {"compact_p95_over_raw": ("<=", 3), "action_overhead_ms": ("<=", 50), "cpu_seconds": ("<=", 46.21), "worker_loop_delay_p99_ms": ("<=", 50), "core_delay_p99_ms": ("<=", 10),
             "navigation_accuracy_pct": (">=", 99), "false_success": ("<=", 0), "uncertain_write_replay": ("<=", 0), "cross_user_mix_up": ("<=", 0)},
"J09.01-b": {"works_reclaimed_pct": (">=", 100), "cross_work_mix_up": ("<=", 0)},
"J09.07-a": {"cross_user_mix_up": ("<=", 0), "unexplained_errors": ("<=", 0)},
"J09.08-a": {"cross_user_mix_up": ("<=", 0), "unexplained_errors": ("<=", 0), "refused_below_capacity": ("<=", 0)},
"J09.08-b": {"cross_user_mix_up": ("<=", 0)},
"J07.06-b": {"input_wrongly_counted_as_delivered": ("<=", 0)},
"J09.02-a": {"leaked_processes": ("<=", 0), "leaked_files": ("<=", 0), "abnormal_ends": ("<=", 0)},
}
# Measurements that are written down and decide nothing. Each says why, and no gate of performance rests on it alone.
NO_LIMIT = {
"J05.06-a": "a comparison of two ways to do one job: both are written down, and API-T08 asks for the benefit to be judged",
"J09.01-a": "the baseline the runs with five and ten people are held against",
}
# What a PASS of these cells has to rest on, besides evidence. The ledger refuses it otherwise.
AT_LEAST = {"J09.01-b": {"works": 10}, "J09.07-a": {"people": 5}, "J09.08-a": {"people": 10}, "J09.08-b": {"people": 10}, "J09.02-a": {"people": 10, "hours": 24}, "J08.03-a": {"works": 2}, "J01.04-a": {"browsers": 5}}
# These change something real: a PASS needs a request noted before it was sent and confirmed afterwards.
AT_LEAST.update({a: {"effects": 1} for a in "J02.02-a J02.05-b J04.02-a J04.03-a J04.03-b J04.03-g J04.04-a J04.04-b J04.04-f J05.04-a J05.04-b J06.01-d J06.02-a J06.03-a J06.04-a".split()})
# Everything a person, a client or a Work can lose, and when it is tried again after it was ended.
AUTHORITY_KINDS = ("grant", "portal_sign_in", "work", "target_sign_in", "membership", "role", "replaced_password")
AUTHORITY_CELLS = {"J09.06-a": ("NOW",), "J09.06-b": ("RESTART",), "J09.06-c": ("UPGRADE", "ROLLBACK"), "J09.06-d": ("RESTORE",)}
