# The live viewer

One page for a browser and for a desktop: the person signs in there, watches the AI work, takes control and returns it. It opens
once and stays for as long as the session lives. Closing a Work ends access immediately, even while cleanup runs.
Signing in to the same desktop again starts a different session. An old viewer says its session ended and cannot show the new one.

## What is common and what is not

| Part | File | Browser | Desktop |
|---|---|---|---|
| Page, toolbar, states, buttons, words, closing, endings | `poc/mcp/native_login_view.mjs`, `poc/mcp/viewer/shell.js`, `viewer.css` | same | same |
| Pictures and input | `poc/mcp/viewer/browser.js`, `desktop.js` | one JPEG stream, input bound to the stream it was aimed at | the newest PNG by revision, input under the controller's epoch |
| Server | `reach-gateway/src/viewer/`, `desktop_viewer.rs` | lease of the session | link and proof of the page |
| Core | `reach-core/src/workers/live_view.rs`, `desktop/view.rs` | who has control, of this session | the same, of this desktop |

`contract/gen_view_assets.mjs --write` puts the page into the Gateway. There is no streaming server, no model and no remote-control
engine beside what Reach had.

## States

| Toolbar | When | Buttons |
|---|---|---|
| AI control | the AI has the session | Take control, Close viewer |
| AI working | a request of the AI is running at this moment | Take control, Close viewer |
| AI idle | nobody used the session for ten seconds | Take control, Close viewer |
| AI is paused | control was offered to the person (a sign-in, or the AI asked) and they have not used it yet | Take control, Return control, Close viewer |
| Taking control | the AI's running request is waited for | Close viewer |
| Your control | the person has it, in this window | Return control, Close viewer |
| Your control, other window | the person has it in another viewer of the same desktop | Take control, Close viewer |
| Returning control | the last input is waited for | Close viewer |
| Reconnecting | the picture's line dropped; the page comes back by itself | as before |
| Session expired, Session closed, Work ended, Disconnected, No access, Reach is restarting, Reach was restarted | the session said why it ended, or another run of Reach answered | Back to the application, Open Reach, and Open viewer when the same Work has the application open again |

The page asks the session once a second and shows what it answers. It guesses nothing.

- The bar names the AI connection and the Work, by the names the person gave them, and says what that AI does: works, has control, or has been
  idle for so long. With several sessions open the name is a choice of the person's own sessions, browsers and desktops. The names are for
  reading; no right depends on them.
- **Live** with the time since the picture last changed tells a page at rest from a broken line. When Reach has not answered for ten seconds the
  bar says so and offers **Try again**.
- Every ending says whether a sign-in is saved for the application. A page that knew an earlier run of Reach says that Reach was restarted.
- Two minutes before a session that waits for the person ends, the bar says so.

## Two rights

To watch and to act are asked for apart, on the server, at every request, and again every second while a picture stands still.

- To watch: the person's own Reach session, the session of their own Work, and the Browser (or RDP) engine. Who has only Native API
  signs in to the application and sees nothing after that.
- To act: the same, and control. While the AI has a browser there is no driver that could take a click. A desktop takes input only from
  the one viewer that holds control, under the present epoch. Each takeover starts a new epoch, even between two windows of the
  same person. Delayed input and hand-backs for a previous controller are refused.
- A watcher sends no clipboard, renews no Reach session and keeps no browser or desktop open. The one thing the window that shows a browser
  decides is the size of the page (see Pictures).
- A refused action or invalid link does not extend the Reach sign-in.
- The link holds no credential. It is good only with the session of the person it was made for.

## Control

- **Take control** first stops new requests of the AI (`HUMAN_CONTROL`), then waits up to 60 seconds for the one that runs. A single
  action is neither cancelled nor sent again, and it gets its own answer. A batch stops after the step it is at, a text after the part
  that is on its way, and the look after an action is left out; the answer says how far it came. If the request does not end, control
  stays with the AI and the page says so.
- Then control moves. What the AI had observed is no longer good, and the pages stay as they are.
- **A long paste** goes in parts of up to 512 Unicode code points, in order and never cut inside a character. When one does not arrive, the rest is not sent
  and the page says how many characters are there for certain. Lines of a paste stay lines: on a page as text, on a desktop with Enter.
  While a paste of several parts goes in, the page counts. A second paste waits for the first.
- **An input is carried out once.** A browser whose connection breaks before the answer sends the same request again by itself, without
  telling the page. Each input has an identifier (`x-reach-input`), and Reach does not carry out one it has had: the answer is that
  nobody knows, and the person looks first. No answer in time, 502 and 504 are told in the same way.
- **Return control** stops accepting new input and waits for queued input in order. If an answer is missing or input was refused,
  control stays with the person. Check the picture before deciding whether to re-enter anything or return without that input.
  Each input has 35 seconds for its answer (Reach itself gives up after 30). A timeout means the input may already have arrived. Reach drops dependent input
  and asks once, naming the kind of input and never its content: **Check and try again** or **Return control anyway**. Reach never replays an uncertain write. After hand-back the page watches and the AI observes afresh.
- An input that Reach knows it did not carry out, because the page went on to another site or the picture changed, is told and not asked
  about again. A window that closes while an input is sent is told as closed, and the input is not sent again.
- **Cancel sign-in** is there only while a sign-in goes on. It asks once, closes the page and saves nothing.
- **Close viewer** or closing the window during takeover withdraws only that window’s request, even if the withdrawal
  reaches Reach first. Closing a second window cannot cancel the first window’s request. If control has already moved, Close viewer
  asks what to do with it. When the window itself is gone, control stays with the person.
- A desktop window that lost control cannot return or keep it. Reach answers `NOT_CONTROLLER`. Kept control ends with
  the desktop session. An AI action admitted for a previous session cannot continue on a replacement (`NOT_READY`).
- The AI never takes control back by itself, and a window that is closed gives nothing back.
- **Close viewer** while watching ends that window's picture and nothing else. With control it asks: return control and close, close and keep
  the AI paused, or stay.
- A Work's application in the Portal has **Watch AI** (or **Open trusted viewer** when the person has control). It opens the same session.
- One window at a time shows a browser session. A newer one takes the picture over, and the older one says so.

A paused session waits as long as it always did: a browser 15 minutes from the time control was taken, a desktop as long as its idle limit
(5 minutes unless the configuration says otherwise).

## Pictures

A browser at rest draws nothing. It draws while somebody watches: up to five pictures a second while the page changes, one a second while
it stands still, 2560 by 1440 at most. The browser is asked for one picture at a time, and for the next only when the last one is written
to the person: a slow line gets fewer pictures, never a queue. The same picture is not sent twice. A window that watches and is hidden asks
for none. If attaching to a tab times out, Reach detaches any late session and retries while watched, waiting up to three seconds between attempts.

To see what this costs the AI: `cargo test -p reach-core --test work_sessions what_a_watcher_costs_the_ai -- --ignored --nocapture`.

**One size for both.** The person's window decides the size of the page, for control and for looking on: its own proportions, from 1024 by 576 to
2560 by 1440, in even pixels. Whoever begins to look on has the page fitted once, between two requests of the AI; a request that runs is waited
for. Return control keeps that size, so neither side sees the page move. A difference of up to two in a hundred changes nothing, and a window
that is changed while it only looks on changes only the picture. After a change of size the AI's places on the page (`browser_act_point`) are
refused as `viewport_changed` until it looks again; its references go on working. `browser_preview` shows a page above 1280 by 720 smaller and says
`picture_to_page`. A lease that ends in any other way than Return control leaves the page at the size it had before.

A desktop hides the previous controller’s picture until a frame from the current epoch arrives. Late state replies cannot
move the toolbar back to an earlier owner. A desktop makes one picture at a time. The AI waits for one that is being made for a viewer; a viewer never keeps the AI waiting for more
than that one.

## Journal

Kind `control`: `control_taken`, `control_returned` and `control_kept`, with the person, the Work, the application, from whom to whom, and how
it ended. The last 2,000 are kept, apart from the other events. Nothing of the screen or of what was typed is written.
