import {readFileSync} from "node:fs";

const brandAsset=name=>readFileSync(new URL("../reach-core/portal-ui/assets/brand/"+name,import.meta.url),"utf8");
export const favicon=brandAsset("reach-favicon.svg");
// Inline styles are blocked by the viewer CSP. Keep the geometry and use
// presentation attributes for scriptless pages, plus view.css for dark mode.
export const symbol=brandAsset("reach-symbol.svg").trim()
  .replace(' xmlns="http://www.w3.org/2000/svg"',"")
  .replace(/<style>.*?<\/style>/s,"")
  .replace('aria-labelledby="t"','aria-label="DataRelay Reach logo"')
  .replace(' id="t"',"")
  .replace('class="m"','class="reach-mark" stroke="#0d9488"');
export const brand='<link rel="icon" type="image/svg+xml" href="/native-login/member/assets/reach-favicon.svg">'+symbol;
export const siteReasons={
  AUTH_REQUIRED:"Sign-in is required.",
  LIMIT_EXCEEDED:"The connection limit has been reached.",
  OUTCOME_UNKNOWN:"Reach could not confirm the result of the last request.",
  SITE_BUSY:"The site is busy.",
  SITE_UNAVAILABLE:"The site is unavailable.",
  VIEWER_UNAVAILABLE:"The sign-in viewer is unavailable.",
  CONNECT_VIA_ASSISTANT:"This site requires a connection from your assistant."
};
export const addressWarning="이 화면의 주소가 DataRelay Reach 주소(REACH_HOST)인지 브라우저 주소창에서 직접 확인하세요. 로고만으로는 이 화면이 진짜인지 알 수 없습니다.";
export const expiredCss=`:root{color-scheme:light dark;--page:#fcfcfc;--panel:#fff;--line:#e5e7eb;--text:#1f2937;--soft:#4b5563}
@media (prefers-color-scheme:dark){:root{--page:#1a1a1a;--panel:#262626;--line:#454545;--text:#f7f7f7;--soft:#d1d5db}.reach-mark{stroke:#2dd4bf}}
body{margin:0;min-height:100vh;display:grid;place-items:center;background:var(--page);color:var(--text);font:15px/1.6 Inter,system-ui,-apple-system,"Segoe UI",sans-serif}
main{box-sizing:border-box;width:min(100% - 32px,30rem);padding:28px;border:1px solid var(--line);border-radius:8px;background:var(--panel)}
svg{width:36px;height:auto;display:block}h1{margin:16px 0 8px;font-size:20px;line-height:1.35}p{margin:8px 0;color:var(--soft);overflow-wrap:anywhere}`;
export const expiredHtml=`<!doctype html><html lang="ko"><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>DataRelay Reach · Browser sign-in</title>
<link rel="icon" type="image/svg+xml" href="/native-login/member/assets/reach-favicon.svg">
<style>${expiredCss}</style>
<main>${symbol}<h1>이 로그인 링크는 만료되었거나 사용할 수 없습니다</h1>
<p>AI 채팅에서 새 로그인 링크를 요청하세요</p><p>${addressWarning}</p></main></html>`;

// Fixed viewer assets. The authenticated human sees the native sign-in page.
// The script retains no frame, login input, or credential history.
export const viewerHeartbeatMs=15000;

export const loginHtml=`<!doctype html>
<html lang="en">
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>DataRelay Reach \u2013 Stellar Cyber sign-in</title>
<link rel="icon" type="image/svg+xml" href="favicon.svg">
<link rel="stylesheet" href="view.css">
<header id="bar" data-control="offered" data-link="new">
  <span id="brand">${symbol}<span id="brand-name">DataRelay Reach</span></span>
  <h1>Stellar Cyber sign-in</h1>
  <span id="address">
    <span id="address-label">Remote page</span>
    <span id="target" hidden></span>
    <button id="address-toggle" type="button" aria-controls="target" aria-expanded="false" aria-label="Show full address" title="Show full address" hidden></button>
  </span>
  <span id="control" role="status">AI is paused</span>
  <span id="state">
    <span id="readiness" role="status">Waiting for Stellar Cyber to confirm sign-in.</span>
    <span id="status" role="status">Connecting to the sign-in viewer\u2026</span>
  </span>
  <span id="actions">
    <button id="more" type="button" aria-controls="input" aria-expanded="false">More</button>
    <button id="return" type="button" aria-describedby="readiness" disabled>Return control</button>
    <button id="take" type="button">Take control</button>
  </span>
</header>
<main id="work">
  <div id="stage" title="Click a field on the screen, then type, paste, or use Tab, Enter and Backspace. Only you see this screen; your assistant never does.">
    <img id="screen" alt="Stellar Cyber browser">
    <textarea id="capture" rows="1" aria-label="Keyboard input for the screen above" autocomplete="off" autocapitalize="off" autocorrect="off" spellcheck="false"></textarea>
  </div>
  <form id="input">
    <p id="hint">This is the Stellar Cyber sign-in page. Only you can see and control it; your assistant never sees this screen.</p>
    <label for="text">Text to send to the focused field</label>
    <input id="text" type="password" autocomplete="off" spellcheck="false">
    <button>Send text</button>
    <button id="cancel" type="button">Cancel sign-in</button>
  </form>
</main>
<section id="notice" hidden>
  <div id="card">
    ${symbol}
    <h2 id="notice-title"></h2>
    <p id="notice-text"></p>
    <p id="address-warning" lang="ko" hidden></p>
    <a id="portal" href="/native-login/member/portal" hidden>Open Reach</a>
  </div>
</section>
<script src="view.js"></script>
</html>`;

export const genericLoginHtml=loginHtml
  .replace(/<title>.*?<\/title>/,"<title>DataRelay Reach · Browser sign-in</title>")
  .replace("<h1>Stellar Cyber sign-in</h1>","<h1>DataRelay Reach · Browser sign-in</h1>")
  
  .replace('<span id="readiness" role="status">Waiting for Stellar Cyber to confirm sign-in.</span>','<span id="readiness" role="status"><span id="ready-text">Waiting for the approved page to load.</span> <span id="guidance" lang="ko">대상 사이트 화면에서 직접 로그인하세요. 비밀번호나 인증 코드는 AI 채팅에 입력하지 마세요. 로그인 후 Return control을 누르세요.</span></span>')
  .replaceAll("Stellar Cyber sign-in","Web application sign-in")
  .replace("This is the Web application sign-in page.","Check the sign-in tab\u2019s origin before entering credentials.")
  .replace("Stellar Cyber browser","Web application browser")
  .replace('id="target"','id="tab-origin"')
  .replace('aria-controls="target"','aria-controls="tab-origin"')
  .replace('<span id="state">','<label id="tab-choices" hidden><span>Tab</span> <select id="tabs" aria-label="Sign-in tab"></select></label><span id="state">');

export const loginCss=`
:root {
  color-scheme: light dark; font-family: Inter,system-ui,-apple-system,"Segoe UI",sans-serif; font-size: 16px;
  /* The colours of the portal (DataRelay Foundation). */
  --page: #f1f1f1; --bar: #ffffff; --panel: #ffffff; --line: #e5e7eb; --line-strong: #808080; --hover: #f1f1f1;
  --text: #1f2937; --soft: #4b5563; --muted: #606875; --primary: #2563eb; --primary-hover: #1d4ed8; --focus: #2563eb;
  --yours: #0d9488; --waiting: #92400e; --lost: #b42318;
}
@media (prefers-color-scheme: dark) {
  :root {
    --page: #111111; --bar: #1f1f1f; --panel: #262626; --line: #454545; --line-strong: #7c7c7c; --hover: #333333;
    --text: #f7f7f7; --soft: #d1d5db; --muted: #b3b3b3; --focus: #60a5fa; --yours: #2dd4bf; --waiting: #f59e0b; --lost: #f87171;
  }
  .reach-mark { stroke: #2dd4bf; }
}
[hidden] { display: none !important; }
html, body { height: 100%; }
body { margin: 0; display: flex; flex-direction: column; height: 100dvh; background: var(--page); color: var(--text); overflow: hidden;
  padding: env(safe-area-inset-top) env(safe-area-inset-right) env(safe-area-inset-bottom) env(safe-area-inset-left); box-sizing: border-box; }
button, input, select { font: inherit; font-size: .84rem; color: inherit; }
button { padding: 0 .8rem; min-height: 34px; border: 1px solid var(--line-strong); border-radius: 8px; background: var(--panel); white-space: nowrap; cursor: pointer; }
button:hover:enabled { background: var(--hover); }
button:disabled { cursor: not-allowed; opacity: .55; }
:focus-visible { outline: 2px solid var(--focus); outline-offset: 2px; }

/* One row. Who has the page is said by the words and by the line under the bar, which has the same colour. */
#bar { --who: var(--waiting); position: relative; z-index: 2; flex: none; box-sizing: border-box; height: 52px; display: flex; align-items: center; gap: .75rem;
  padding: 0 .75rem; background: var(--bar); border-bottom: 2px solid var(--who); }
#bar[data-control="held"] { --who: var(--yours); }
#bar[data-link="lost"] { --who: var(--lost); }
#bar h1 { position: absolute; width: 1px; height: 1px; margin: 0; overflow: hidden; clip-path: inset(50%); white-space: nowrap; }
#brand { flex: none; display: inline-flex; align-items: center; gap: .5rem; font-weight: 600; font-size: .9rem; white-space: nowrap; }
#brand svg { width: 26px; height: auto; flex: none; display: block; }
#address { position: relative; box-sizing: border-box; flex: 0 1 auto; display: flex; align-items: center; gap: .5rem; min-width: 7rem; max-width: 24rem; min-height: 32px; padding-left: .75rem; border-left: 1px solid var(--line); }
#address-label { flex: none; font-size: .75rem; color: var(--muted); }
/* The middle of a long address gives way, never its end: the end says whose site it is. */
#target, #tab-origin { display: flex; min-width: 0; font-size: .84rem; font-weight: 500; white-space: nowrap; overflow: hidden; }
#target > :first-child, #tab-origin > :first-child { flex: 0 1 auto; min-width: 0; overflow: hidden; text-overflow: ellipsis; }
#target > :last-child:not(:first-child), #tab-origin > :last-child:not(:first-child) { flex: none; max-width: 100%; }
#address-toggle { flex: none; width: 28px; min-height: 28px; padding: 0; border-color: transparent; background: transparent; }
#address-toggle::before { content: ""; display: block; width: 7px; height: 7px; margin: -3px auto 0; border: solid currentColor; border-width: 0 1.5px 1.5px 0; transform: rotate(45deg); }
#address-toggle[aria-expanded="true"]::before { margin-top: 5px; transform: rotate(225deg); }
/* The whole address opens over the picture, so that nothing moves and the remote page keeps its size. */
#address-toggle[aria-expanded="true"] { margin-left: auto; }
#address:has([aria-expanded="true"]) > #target, #address:has([aria-expanded="true"]) > #tab-origin {
  position: absolute; top: calc(100% + 8px); left: 0; display: block; box-sizing: border-box; width: max-content; max-width: min(36rem, calc(100vw - 9rem)); padding: .6rem .75rem;
  border: 1px solid var(--line-strong); border-radius: 8px; background: var(--panel); white-space: normal; overflow-wrap: anywhere; line-height: 1.45; user-select: all; }
#control { flex: none; display: inline-flex; align-items: center; gap: .45rem; min-width: 8.4rem; font-size: .84rem; font-weight: 600; white-space: nowrap; }
#control::before { content: ""; flex: none; width: 8px; height: 8px; border-radius: 50%; background: var(--who); }
/* What is said changes, its place never does: the stage also sets the size of the remote page. */
#state { flex: 1 1 10rem; min-width: 0; display: grid; font-size: .78rem; line-height: 1.3; color: var(--soft); align-items: center; }
#state > * { grid-area: 1 / 1; box-sizing: border-box; width: 100%; block-size: 2.6em; overflow: auto; overflow-wrap: anywhere; scrollbar-width: none; display: flex; flex-direction: column; justify-content: safe center; }
#state:has(> #status:not(:empty)) > #readiness { opacity: 0; }
#status { color: var(--text); }
#status:empty { opacity: 0; pointer-events: none; }
/* How to go about it is said until the person has the page, then what the page is waiting for. */
#bar[data-control="offered"] #readiness:has(> #guidance) > #ready-text, #bar:not([data-control="offered"]) #guidance { display: none; }
#tab-choices { flex: 0 1 auto; display: flex; align-items: center; gap: .4rem; min-width: 0; font-size: .78rem; color: var(--muted); }
#tabs { min-width: 0; max-width: 11rem; height: 34px; padding: 0 .4rem; border: 1px solid var(--line-strong); border-radius: 8px; background: var(--panel); color: var(--text); }
#actions { flex: none; display: flex; align-items: center; gap: .5rem; }
#more { border-color: transparent; background: transparent; }
#more[aria-expanded="true"] { background: var(--hover); }
#bar[data-control="offered"] #take, #bar:not([data-control="offered"]) #return { border-color: var(--primary); background: var(--primary); color: #fff; }
#bar[data-control="offered"] #take:hover:enabled, #bar:not([data-control="offered"]) #return:hover:enabled { background: var(--primary-hover); }
#bar:not([data-control="offered"]) #take { display: none; }

#work { position: relative; flex: 1; min-height: 0; display: flex; flex-direction: column; }
#stage { position: relative; flex: 1; min-height: 0; overflow: hidden; display: flex; justify-content: center; align-items: flex-start; }
#screen { display: block; flex: none; width: 100%; height: auto; background: var(--panel); cursor: default; transition: opacity .15s; }
#bar[data-link="lost"] ~ #work #screen { opacity: .45; }
#screen[data-cursor="text"] { cursor: text; }
#screen[data-cursor="pointer"] { cursor: pointer; }
#screen[data-cursor="wait"] { cursor: wait; }
#screen[data-cursor="not-allowed"] { cursor: not-allowed; }
#screen[data-cursor="crosshair"] { cursor: crosshair; }
#screen[data-cursor="grab"] { cursor: grab; }
.press { position: absolute; width: 28px; height: 28px; margin: -14px 0 0 -14px; border: 2px solid var(--primary); border-radius: 50%; pointer-events: none; animation: press .45s ease-out forwards; }
@keyframes press { from { opacity: .9; transform: scale(.4); } to { opacity: 0; transform: scale(1.4); } }
@media (prefers-reduced-motion: reduce) { .press { animation-duration: .01s; } #screen { transition: none; } }
#capture { position: absolute; left: 0; top: 0; width: 1px; height: 1px; padding: 0; border: 0; opacity: 0; resize: none; overflow: hidden; }

/* On a computer one types on the page itself. What is needed seldom waits behind More. */
#input { position: absolute; z-index: 1; top: 8px; right: .75rem; box-sizing: border-box; width: min(22rem, calc(100% - 1.5rem)); display: grid; grid-template-columns: 1fr auto; gap: .6rem; margin: 0; padding: 1rem;
  border: 1px solid var(--line-strong); border-radius: 8px; background: var(--panel); font-size: .84rem; }
#bar:not(:has(#more[aria-expanded="true"])) ~ #work #input { display: none; }
#input > p, #input > label { grid-column: 1 / -1; margin: 0; }
#hint { padding-bottom: .6rem; border-bottom: 1px solid var(--line); color: var(--soft); line-height: 1.5; }
#text { box-sizing: border-box; min-width: 0; width: 100%; height: 36px; padding: 0 .6rem; border: 1px solid var(--line-strong); border-radius: 8px; background: var(--page); }
#cancel { grid-column: 1 / -1; justify-self: start; color: var(--lost); }

#notice { flex: 1; overflow: auto; display: grid; place-items: center; padding: 1rem; overflow-wrap: anywhere; }
#card { box-sizing: border-box; width: min(100%, 30rem); padding: 1.75rem; border: 1px solid var(--line); border-radius: 8px; background: var(--panel); line-height: 1.6; font-size: .94rem; }
#card svg { width: 36px; height: auto; display: block; }
#card h2 { margin: 1rem 0 .5rem; font-size: 1.25rem; line-height: 1.35; }
#card p { margin: .5rem 0; color: var(--soft); }
#portal { display: inline-block; margin-top: .75rem; color: var(--focus); text-underline-offset: .2em; }

/* Between a laptop and a phone the words that explain themselves go first. */
@media (max-width: 1400px) { #address-label { display: none; } #address { max-width: 19rem; } }
@media (max-width: 1300px) { #brand-name { display: none; } }
@media (max-width: 1000px) { #address { max-width: 14rem; } #control { min-width: 0; } }
@media (max-width: 760px) {
  #bar { height: auto; display: grid; grid-template-columns: auto minmax(0, 1fr) auto; gap: .35rem .6rem; padding: .35rem .6rem; }
  #address { max-width: none; border: none; padding: 0; min-height: 30px; }
  #address:has([aria-expanded="true"]) > #target, #address:has([aria-expanded="true"]) > #tab-origin { left: -2.4rem; max-width: calc(100vw - 1.2rem); }
  #address-toggle { width: 36px; min-height: 30px; }
  #control { min-width: 0; font-size: .78rem; }
  #state { grid-column: 1 / -1; }
  #tab-choices { grid-row: 3; grid-column: 1 / 3; }
  #tab-choices > span { display: none; }
  #tabs { width: 100%; max-width: none; height: 44px; }
  #actions { grid-row: 3; grid-column: 3; justify-self: end; }
  #actions button { min-height: 44px; }
  /* Without a choice of tabs the buttons have the row to themselves. */
  #bar:not(:has(#tab-choices:not([hidden]))) #actions { grid-column: 1 / -1; }
  #more { display: none; }
  /* A phone has no keyboard to type on the page before a field is touched: the text box stays at hand. */
  #input, #bar:not(:has(#more[aria-expanded="true"])) ~ #work #input { position: static; width: auto; display: flex; align-items: center; gap: .4rem; padding: .35rem .6rem; border: 0; border-top: 1px solid var(--line); border-radius: 0; background: var(--bar); }
  #input label { position: absolute; width: 1px; height: 1px; overflow: hidden; clip-path: inset(50%); }
  #hint { display: none; }
  #text { flex: 1 1 4rem; height: 40px; font-size: 1rem; }
  #input button { flex: none; min-height: 40px; }
}
@media (max-width: 420px) { #actions button { padding: 0 .6rem; } #input button { padding: 0 .5rem; } #tab-choices { grid-column: 1 / 3; } }
/* An open on-screen keyboard leaves a short window: give the remote page what the fixed rows can spare. */
@media (max-width: 760px) and (max-height: 560px) { #state { font-size: .72rem; } #bar { gap: .2rem .6rem; } }
`;

const loginScriptSource=`
"use strict";
const CONTINUE = __CONTINUE__;
const GENERIC = __GENERIC__;
const streamSilenceMs = __VIEWER_HEARTBEAT__ * 3;
const stage = document.getElementById("stage");
let screen = document.getElementById("screen");
const capture = document.getElementById("capture");
const input = document.getElementById("text");
const status = document.getElementById("status");
const waitingForImage = "Viewer connected. Waiting for the first sign-in image…";
const reconnecting = "Reconnecting to the sign-in screen…";
// Shown when a click or key has been on its way for a while, so the person knows it was taken and is not lost.
const sending = "Sending your input to the sign-in page…";
const submit = document.getElementById("return");
const cancel = document.getElementById("cancel");
const readiness = document.getElementById("readiness");
const readyText = document.getElementById("ready-text") ?? readiness;
let stopped = false, returning = false, pumping = false, composing = false, frameUrl, frameRequest, geometry;
const tabs = GENERIC ? document.getElementById("tabs") : null;
const tabOrigin = GENERIC ? document.getElementById("tab-origin") : null;
// A secondary (re-authentication) viewer pairs the generic script with the Stellar Cyber markup, so look for either element.
const target = tabOrigin || document.getElementById("target");
const bar = document.getElementById("bar");
const controlLabel = document.getElementById("control");
const take = document.getElementById("take");
const more = document.getElementById("more");
// The AI cannot use the browser from the moment this link was made until the person returns it. "offered" is that time
// before the person has said they want to use the page: they read the address first, and nothing is sent yet.
let control = "offered";
const controlText = {offered:"AI is paused",held:"You have control",returning:"Returning control"};
function show(next = control, link = bar.dataset.link) {
  control = next;
  bar.dataset.control = next;
  bar.dataset.link = link;
  controlLabel.textContent = link === "lost" ? "Reconnecting" : controlText[next];
}
function takeControl() {
  if (stopped || returning || control !== "offered") return;
  show("held");
}
take.addEventListener("click",()=>{ takeControl(); capture.focus({preventScroll:true}); });
function openMore(open) { more.setAttribute("aria-expanded",String(open)); if (open) input.focus(); }
more.addEventListener("click",()=>openMore(more.getAttribute("aria-expanded") !== "true"));
window.addEventListener("keydown",event=>{
  if (event.key !== "Escape" || event.target === capture) return;
  if (more.getAttribute("aria-expanded") === "true") { openMore(false); more.focus(); }
  if (addressToggle.getAttribute("aria-expanded") === "true") { expandAddress(false); addressToggle.focus(); }
});
let switching = false, acknowledgedStream = null, tabOptions = "";
let pointerTimer, recentPoint, pointerEpoch = 0;
// Input the page refused (a lost keystroke), and how long a hand-back waits for queued input to be acknowledged.
let failedInputs = 0, acknowledgedFailures = 0;
// Set when a click was dropped as out of date: keys and text wait until the person clicks again, so they cannot land in whichever field was focused before.
// A new click clears it when queued; if that click is dropped too, it is set again and everything queued behind it is dropped with it.
// The same holds for a click, Tab, Enter or another key that moves the focus when nobody can say what became of it.
let needsClick = false;
const movesFocus = action => action.kind === "click" || (action.kind === "key" && ["Tab","Shift+Tab","Enter","Escape"].includes(action.key));
// A preview is showing at the product (sent, not yet committed or cleared). A commit that never arrives must not leave it there.
let previewing = false, previewSeq = 0;
const flushLimitMs = 30000;
let nextFrame, rendering = false;
const addressToggle = document.getElementById("address-toggle");
function expandAddress(expanded) {
  // The chip leaves its place while it is open; the place stays, so that nothing beside it moves.
  const place = document.getElementById("address");
  place.style.minWidth = expanded ? place.offsetWidth + "px" : "";
  addressToggle.setAttribute("aria-expanded",String(expanded));
  const label = expanded ? "Hide full address" : "Show full address";
  addressToggle.setAttribute("aria-label",label);
  addressToggle.title = label;
}
function measureAddress() {
  if (!target || target.hidden || !target.textContent) return;
  // Measure the collapsed chip without reserving space for its own disclosure.
  const expanded = addressToggle.getAttribute("aria-expanded") === "true";
  expandAddress(false);
  addressToggle.hidden = true;
  const start = target.firstElementChild;
  addressToggle.hidden = target.scrollWidth <= target.clientWidth && start.scrollWidth <= start.clientWidth;
  if (expanded && !addressToggle.hidden) expandAddress(true);
}
function showAddress(origin) {
  // What does not fit is left out in the middle: the end of the name says whose site it is.
  const end = origin.length > 32 ? origin.length - 16 : origin.length;
  target.replaceChildren(...[origin.slice(0,end),origin.slice(end)].filter(Boolean).map(part=>{
    const piece = document.createElement("span");
    piece.textContent = part;
    return piece;
  }));
  target.title = origin;
  target.hidden = false;
  measureAddress();
}
addressToggle.addEventListener("click",()=>expandAddress(addressToggle.getAttribute("aria-expanded") !== "true"));
window.addEventListener("resize",measureAddress);
let viewportTimer, lastViewport = "", viewportBlockedUntil = 0;
const queue = [];
const keys = new Set(["Tab","Shift+Tab","Enter","Escape","Backspace","Delete",
  "ArrowLeft","ArrowRight","ArrowUp","ArrowDown","Home","End","Control+a","Shift+ArrowLeft","Shift+ArrowRight","Shift+Home","Shift+End"]);
const pause = ms => new Promise(resolve => setTimeout(resolve,ms));
// The frame keeps the page's aspect ratio and is as large as the window allows; pointer mapping uses this box.
function fit() {
  if (!geometry) return;
  // Layout size in CSS pixels (clientWidth), not the on-screen rectangle: they differ when the page is zoomed.
  const width = stage.clientWidth, height = stage.clientHeight;
  if (!width || !height) return;
  screen.style.width = Math.max(1,Math.floor(Math.min(width,height * geometry.width / geometry.height))) + "px";
}
// While the person holds control the browser takes the size of this window in device pixels, so the picture is shown
// pixel for pixel instead of a smaller one stretched. The server bounds the size and restores the original on hand-back.
function desiredViewport() {
  const ratio = window.devicePixelRatio || 1;
  return {width:Math.round(stage.clientWidth * ratio),height:Math.round(stage.clientHeight * ratio)};
}
// A refused or failed request is asked again after a pause, even if the page never paints another frame.
function retryViewport() {
  lastViewport = "";
  viewportBlockedUntil = Date.now() + 3000;
  setTimeout(scheduleViewport, 3050);
}
function scheduleViewport() {
  if (stopped || returning || switching || viewportTimer || !stage.clientWidth || !stage.clientHeight) return;
  const want = desiredViewport();
  if (want.width + "x" + want.height === lastViewport || Date.now() < viewportBlockedUntil) return;
  viewportTimer = setTimeout(async () => {
    viewportTimer = null;
    if (stopped || returning || switching) return;
    const now = desiredViewport();
    const key = now.width + "x" + now.height;
    if (key === lastViewport) return;
    lastViewport = key;
    try {
      const response = await fetch("viewport",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify(now)});
      // 422: this browser has no adjustable viewport; 404: the sign-in ended. Anything else (busy, rejected) is tried again.
      if (!response.ok && response.status !== 422 && response.status !== 404) retryViewport();
    } catch { retryViewport(); }
  },250);
}
function resized() { fit(); scheduleViewport(); }
window.addEventListener("resize",resized);
if (typeof ResizeObserver !== "undefined") new ResizeObserver(resized).observe(stage);
function notice(title,text,returned=false) {
  const warning = document.getElementById("address-warning");
  warning.hidden = !GENERIC || returned;
  if (!warning.hidden) warning.textContent = ${JSON.stringify(addressWarning)}.replace("REACH_HOST",location.host);
  if (GENERIC && returned && !CONTINUE) document.getElementById("notice").lang = "ko";
  bar.hidden = true;
  document.getElementById("work").hidden = true;
  document.getElementById("notice-title").textContent = title;
  document.getElementById("notice-text").textContent = text;
  document.getElementById("notice").hidden = false;
  // While this tab goes on to finish a connection there is nothing to choose.
  document.getElementById("portal").hidden = Boolean(CONTINUE);
}
function stop(message) {
  stopped = true;
  clearTimeout(pointerTimer);
  queue.length = 0;
  nextFrame = null;
  frameRequest?.abort();
  if (frameUrl) URL.revokeObjectURL(frameUrl);
  screen.removeAttribute("src");
  input.value = capture.value = "";
  input.disabled = capture.disabled = submit.disabled = cancel.disabled = true;
  status.textContent = message;
}
// Input is taken only for a picture the server knows was shown. The word that it was can get lost on its way while the
// pictures go on arriving, so it is said again (saying it twice does nothing); when it cannot be said at all, the stream
// is opened anew instead of leaving a page that looks alive and takes nothing.
async function acknowledge(stream,sequence,request) {
  const over = () => stopped || request !== frameRequest || request.signal.aborted;
  for (let attempt = 0; attempt < 6 && !over(); attempt++) {
    try {
      const response = await fetch("painted",{method:"POST",headers:{"Content-Type":"application/json"},
        body:JSON.stringify({stream,sequence}),signal:AbortSignal.any([request.signal,AbortSignal.timeout(1500)])});
      if (over()) return;
      if (response.ok) { acknowledgedStream = stream; return; }
    } catch { if (over()) return; }
    await pause(200 * 2 ** attempt);
  }
  if (!over()) request.abort();
}
async function paintFrames() {
  if (rendering) return;
  rendering = true;
  try {
    while (nextFrame && !stopped) {
      const {bytes,width,height,sequence,stream,request} = nextFrame;
      nextFrame = null;
      const url = URL.createObjectURL(new Blob([bytes],{type:"image/jpeg"}));
      const image = new Image();
      image.src = url;
      try { await image.decode(); }
      catch { URL.revokeObjectURL(url); continue; }
      if (stopped || request !== frameRequest || request.signal.aborted) {
        URL.revokeObjectURL(url);
        continue;
      }
      // The picture already decoded above is shown by changing the source of the element that is on the page. Swapping
      // the element itself would remove the one a button went down on, and the browser sends no click for a press whose
      // starting element is gone: a click that spans a new picture would be lost without a word.
      screen.src = url;
      geometry = {width,height};
      fit();
      scheduleViewport();
      if (frameUrl) URL.revokeObjectURL(frameUrl);
      frameUrl = url;
      if (stream && !request.paintReported) {
        request.paintReported = true;
        requestAnimationFrame(() => requestAnimationFrame(() => void acknowledge(stream,sequence,request)));
      }
      show(control,"live");
      if (status.textContent === waitingForImage || status.textContent === reconnecting) status.textContent = "";
    }
  } finally { rendering = false; }
}
async function showStream(response,request,receiving) {
  const reader = response.body.getReader();
  const stream = response.headers.get("x-isoc-viewer-stream");
  let chunk = new Uint8Array(0), offset = 0, shownSequence = 0;
  async function exactBytes(length) {
    const result = new Uint8Array(length);
    let written = 0;
    while (written < length) {
      if (offset === chunk.length) {
        const next = await reader.read();
        if (next.done) throw Error("Stream ended");
        receiving();
        chunk = next.value;
        offset = 0;
      }
      const count = Math.min(length - written, chunk.length - offset);
      result.set(chunk.subarray(offset,offset + count),written);
      offset += count;
      written += count;
    }
    return result;
  }
  try {
    while (!stopped) {
      const header = new DataView((await exactBytes(12)).buffer);
      const length = header.getUint32(0), sequence = header.getUint32(4);
      if (!length) continue;
      const width = header.getUint16(8), height = header.getUint16(10);
      if (length > 4 * 1024 * 1024 || !width || !height || sequence <= shownSequence) throw Error("Malformed frame");
      const bytes = await exactBytes(length);
      if (stopped) break;
      shownSequence = sequence;
      nextFrame = {bytes,width,height,sequence,stream,request};
      void paintFrames();
    }
  } finally {
    await reader.cancel().catch(()=>{});
    reader.releaseLock();
  }
}
async function connect() {
  while (!stopped) {
    const request = new AbortController();
    frameRequest = request;
    acknowledgedStream = null;
    clearPointer();
    let silenceTimer;
    const receiving = () => {
      clearTimeout(silenceTimer);
      silenceTimer = setTimeout(() => request.abort(),streamSilenceMs);
    };
    try {
      receiving();
      const response = await fetch("stream",{cache:"no-store",signal:request.signal});
      if ((response.status === 404 || response.status === 403) && !returning) {
        stop("");
        notice("This sign-in session has ended",GENERIC ? "AI 채팅에서 새 로그인 링크를 요청하세요" : "Go back to your assistant and connect again to start a new sign-in.");
        return;
      }
      if (response.ok && response.body) {
        if (tabs && response.headers.has("x-isoc-viewer-tab")) {
          showAddress(response.headers.get("x-isoc-viewer-origin") || "No committed origin");
        } else if (target && response.headers.get("x-isoc-viewer-origin")) {
          showAddress(response.headers.get("x-isoc-viewer-origin"));
        }
        receiving();
        if (!geometry && !returning) status.textContent = waitingForImage;
        await showStream(response,request,receiving);
      }
    } catch {}
    finally {
      clearTimeout(silenceTimer);
      request.abort();
    }
    if (!stopped && !returning) {
      geometry = null;
      show(control,"lost");
      status.textContent = reconnecting;
      await pause(350);
    } else if (!stopped) await pause(350);
  }
}
// Every click, key and piece of text goes out in the order it happened. Nothing is dropped while a screen
// refresh or an earlier input is still in flight; consecutive text is sent as one piece.
async function post(action) {
  const visible = action.kind !== "move" && action.kind !== "compose";
  const slow = visible ? setTimeout(() => { if (!status.textContent && !stopped) status.textContent = sending; },600) : null;
  try { return await deliver(action); }
  finally {
    clearTimeout(slow);
    if (status.textContent === sending) status.textContent = "";
  }
}
async function deliver(action) {
  for (let attempt = 0; attempt < 6 && !stopped; attempt++) {
    try {
      const {epoch,viewerStream,preview,...inputAction} = action;
      const headers = {"Content-Type":"application/json"};
      if (viewerStream) headers["X-ISOC-Viewer-Stream"] = viewerStream;
      const response = await fetch("input",{method:"POST",headers,body:JSON.stringify(inputAction)});
      if (response.status === 404) { stop(""); notice("This sign-in session has ended",GENERIC ? "AI 채팅에서 새 로그인 링크를 요청하세요" : "Go back to your assistant and connect again to start a new sign-in."); return false; }
      if (response.ok) {
        if (action.kind === "compose") return true;
        if (action.kind === "move") {
          const {cursor} = await response.json();
          if (epoch === pointerEpoch && viewerStream === acknowledgedStream && !stopped) screen.dataset.cursor = cursor;
        } else status.textContent = "";
        return true;
      }
      // 412: the server found the picture or its geometry changed since the person aimed. Such a click is never replayed:
      // the person aims again at what is on screen now, and what was typed behind it would land in the wrong place, so it
      // is dropped too. (409 means the server has not yet registered the painted picture; the server re-checks the picture
      // and its geometry on every attempt, so asking again cannot land a click on a different picture.)
      if (action.kind === "move" && response.status === 412) return false;
      if (action.kind === "click" && response.status === 412) {
        return holdUntilClick("The screen changed, so your click was not sent. Click again.");
      }
      // A preview is tried once: it is replaced by the next one, and waiting to retry it would only hold up the commit behind it.
      if (response.status !== 409 || action.kind === "compose") break;
    } catch { break; }
    await pause(150);
  }
  if (!stopped && movesFocus(action)) {
    return holdUntilClick("Reach could not confirm your last click or key. Look at the screen, click where you want to go on, then type.");
  }
  if (action.kind !== "move" && action.kind !== "compose") failedInputs++;
  if (!stopped && action.kind !== "move" && action.kind !== "compose") status.textContent = "Input was not accepted. Try again.";
  // The text that should have replaced the preview was lost: take the preview back out, unless a newer one has replaced it.
  if (action.kind === "text" && action.preview && action.preview === previewSeq) dropPreview(true);
  return false;
}
// What was entered behind a click or key that did not arrive, or of which nobody knows, is not sent: it would go to
// whatever had the focus before (a password into the name field). The person looks and clicks first.
function holdUntilClick(message) {
  failedInputs++;
  if (queue.some(queued => queued.kind !== "move" && queued.kind !== "compose")) failedInputs++;
  queue.length = 0;
  needsClick = true;
  dropPreview();
  status.textContent = message;
  return false;
}
// Takes the half-built syllable back out of the product's field after the text that should have replaced it was lost.
function dropPreview(showing = previewing) {
  if (!showing) return;
  previewing = false;
  queue.push({kind:"compose",text:"",viewerStream:acknowledgedStream});
  void pump();
}
async function pump() {
  if (pumping) return;
  pumping = true;
  try { while (queue.length && !stopped) await post(queue.shift()); }
  finally { pumping = false; }
}
function enqueue(action) {
  if (stopped || returning || switching) return;
  // Before the person has taken control the pointer only looks. Using the page is taking control of it.
  if (control === "offered") {
    if (action.kind === "move") return;
    takeControl();
  }
  action.viewerStream ??= acknowledgedStream;
  if (tabOrigin && !tabOrigin.hidden && !action.viewerStream) {
    if (action.kind !== "move" && action.kind !== "compose") {
      failedInputs++;
      status.textContent = "Wait for the sign-in image before entering input.";
    }
    return;
  }
  if (action.kind === "click") needsClick = false;
  if (needsClick && action.kind === "compose") return;
  if (needsClick && (action.kind === "text" || action.kind === "key")) {
    failedInputs++;
    status.textContent = "This was not typed. Click where you want to type, then type again.";
    dropPreview();
    return;
  }
  if (action.kind === "compose") { previewing = action.text !== ""; previewSeq++; }
  else if (action.kind === "text") { action.preview = previewing ? previewSeq : 0; previewing = false; }
  const last = queue[queue.length - 1];
  if (action.kind === "text" && last?.kind === "text" && last.viewerStream === action.viewerStream && last.text.length + action.text.length <= 2000) last.text += action.text;
  else if (action.kind === "move" && last?.kind === "move") queue[queue.length - 1] = action;
  // A click moves the pointer itself, so a pointer move still waiting in front of it would only delay it.
  else if (action.kind === "click" && last?.kind === "move") queue[queue.length - 1] = action;
  else if (action.kind === "compose" && last?.kind === "compose") queue[queue.length - 1] = action;
  else if (queue.length < 500) queue.push(action);
  else {
    if (action.kind !== "move" && action.kind !== "compose") {
      failedInputs++;
      status.textContent = "Input is backed up. Wait a moment, then try again.";
    }
    return false;
  }
  void pump();
  return true;
}
// The product accepts printable text only: line breaks, tabs and other control characters are dropped here
// (a pasted password often carries a trailing newline).
function sendText(raw) {
  const text = Array.from(String(raw).replace(/[\\u0000-\\u001f\\u007f-\\u009f]/gu,""));
  for (let at = 0; at < text.length; at += 1000) enqueue({kind:"text",text:text.slice(at,at + 1000).join("")});
}
function flushCapture() {
  const value = capture.value;
  capture.value = "";
  if (value) sendText(value);
}
function sourcePoint(event) {
  const bounds = screen.getBoundingClientRect();
  if (!geometry || !bounds.width || !bounds.height) return null;
  const rawX = Math.floor((event.clientX - bounds.left) * geometry.width / bounds.width);
  const rawY = Math.floor((event.clientY - bounds.top) * geometry.height / bounds.height);
  const x = Math.min(geometry.width - 1,Math.max(0,rawX));
  const y = Math.min(geometry.height - 1,Math.max(0,rawY));
  // The size of the picture the person clicked on; the server refuses it if the browser has been resized since.
  return {x,y,w:geometry.width,h:geometry.height};
}
function clearPointer() {
  clearTimeout(pointerTimer);
  pointerTimer = null;
  pointerEpoch++;
  delete screen.dataset.cursor;
}
stage.addEventListener("pointermove",event=>{
  if (event.pointerType !== "mouse" || stopped || returning) return;
  const point = sourcePoint(event);
  recentPoint = point && {...point,viewerStream:acknowledgedStream};
  if (pointerTimer || !recentPoint) return;
  pointerTimer = setTimeout(()=>{
    pointerTimer = null;
    if (recentPoint) enqueue({kind:"move",...recentPoint,epoch:++pointerEpoch});
  },50);
});
stage.addEventListener("pointerleave",clearPointer);
stage.addEventListener("click",event=>{
  if (more.getAttribute("aria-expanded") === "true") openMore(false);
  if (addressToggle.getAttribute("aria-expanded") === "true") expandAddress(false);
  capture.focus({preventScroll:true});
  const point = sourcePoint(event);
  if (!point) return;
  // Show the press on the person's own screen at once, and only for a click that was taken; the page's answer follows
  // in the next picture.
  if (!enqueue({kind:"click",...point})) return;
  const bounds = stage.getBoundingClientRect();
  const mark = document.createElement("div");
  mark.className = "press";
  mark.style.left = (event.clientX - bounds.left) + "px";
  mark.style.top = (event.clientY - bounds.top) + "px";
  mark.addEventListener("animationend",() => mark.remove(),{once:true});
  setTimeout(() => mark.remove(),1000);
  stage.append(mark);
});
capture.addEventListener("keydown",event=>{
  // keyCode 229 is the key an input method consumed: Safari reports the one that ends a composition after compositionend.
  if (event.isComposing || composing || event.key === "Process" || event.keyCode === 229) return;
  const selectAll = (event.ctrlKey || event.metaKey) && !event.altKey && !event.shiftKey && event.key.toLowerCase() === "a";
  const key = selectAll ? "Control+a" : event.shiftKey && keys.has("Shift+" + event.key) ? "Shift+" + event.key : event.key;
  if ((!selectAll && (event.ctrlKey || event.metaKey)) || event.altKey || !keys.has(key)) return;
  event.preventDefault();
  enqueue({kind:"key",key});
});
// Typing, paste (Ctrl/Cmd+V, context menu) and IME commits all arrive as text in the capture field.
// The half-built syllable is shown at the product as it is typed (a composition there), so a Korean word is not one
// syllable behind. The commit is sent the moment the composition ends, before the next syllable's preview, so the
// product never sees them out of order; nothing is sent twice because the capture field is emptied at that moment.
capture.addEventListener("compositionstart",()=>{ composing = true; });
capture.addEventListener("compositionupdate",event=>{
  if (typeof event.data === "string" && event.data.length <= 512) enqueue({kind:"compose",text:event.data});
});
function endComposition(committed) {
  composing = false;
  capture.value = "";
  if (committed) {
    sendText(committed);
    // A commit with nothing the product accepts (control characters only) sends no text, so the preview has to be taken back here.
    dropPreview();
  } else enqueue({kind:"compose",text:""});
}
capture.addEventListener("compositionend",event=>{ endComposition(event?.data || capture.value); });
capture.addEventListener("input",event=>{ if (!event.isComposing && !composing) flushCapture(); });
stage.addEventListener("wheel",event=>{
  event.preventDefault();
  enqueue({kind:"scroll",pixels:Math.round(Math.max(-1600,Math.min(1600,event.deltaY)))});
},{passive:false});
document.getElementById("input").addEventListener("submit",event=>{
  event.preventDefault();
  if (stopped || returning || !input.value) return;
  const text = input.value;
  input.value = "";
  sendText(text);
});
function setReady(ready,loadIssue=false,retry=0) {
  submit.disabled = !ready || switching || returning || stopped;
  const retrying = retry > 0 ? "A page resource returned a server error. Reloading the sign-in page automatically (attempt " + retry + " of 3)." : null;
  if (GENERIC) {
    readyText.textContent = ready ? "The approved page is loaded. Complete any sign-in before returning control." :
      retrying ? retrying :
      loadIssue ? "A web application resource returned a server error." : "Waiting for the approved page to load.";
    return;
  }
  readyText.textContent = ready ? "Stellar Cyber confirmed sign-in. You can return control. Application data readiness is checked separately." :
    retrying ? retrying :
    loadIssue ? "A DP page resource returned a server error. If the sign-in screen remains incomplete, cancel sign-in and reconnect." :
    "Waiting for Stellar Cyber to confirm sign-in.";
}
async function refreshTabs() {
  if (!tabs || switching) return;
  const response = await fetch("tabs",{cache:"no-store"});
  if (!response.ok || switching || stopped) return;
  const state = await response.json();
  if (switching || stopped) return;
  const options = JSON.stringify(state.tabs);
  if (options !== tabOptions) {
    tabs.replaceChildren(...state.tabs.map((tab,index)=>{
      const choice = document.createElement("option");
      choice.value = tab.id;
      choice.textContent = "Tab " + (index + 1) + " · " + (tab.origin || "No committed origin");
      return choice;
    }));
    tabOptions = options;
    document.getElementById("tab-choices").hidden = state.tabs.length < 2;
    measureAddress();
  }
  tabs.value = state.selected ?? "";
}
tabs?.addEventListener("change",async()=>{
  if (stopped || returning || switching) return;
  const id = tabs.value;
  switching = tabs.disabled = submit.disabled = true;
  try {
    const until = Date.now() + flushLimitMs;
    while ((pumping || queue.length) && !stopped && Date.now() < until) await pause(25);
    if (pumping || queue.length || stopped) return;
    const response = await fetch("switch",{method:"POST",headers:{"Content-Type":"application/json"},
      body:JSON.stringify({id})});
    if (!response.ok) status.textContent = "The sign-in tab could not be selected.";
    else lastViewport = "";
  } catch { status.textContent = "The sign-in tab could not be selected."; }
  finally {
    switching = tabs.disabled = false;
    await refreshTabs().catch(()=>{});
  }
});
async function checkReadiness() {
  while (!stopped) {
    if (!returning && !switching) {
      try {
        await refreshTabs();
        const response = await fetch("ready",{cache:"no-store"});
        if (!returning && !stopped) {
          const load = response.status === 425 ? response.headers.get("X-ISOC-Login-Load") : null;
          const attempt = load === "upstream-retrying" ? Number(response.headers.get("X-ISOC-Login-Retry")) : 0;
          setReady(response.status === 204,load === "upstream-error",attempt >= 1 && attempt <= 3 ? attempt : 0);

        }
      } catch { if (!returning && !stopped) setReady(false); }
    }
    await pause(1250);
  }
}
submit.addEventListener("click",async()=>{
  if (stopped || returning || switching) return;
  if (composing) {
    status.textContent = "Finish entering text before returning control.";
    return;
  }
  flushCapture();
  const before = control;
  returning = true;
  show("returning");
  submit.disabled = cancel.disabled = true;
  // What was typed just before the hand-back must reach the product first.
  // The wait ends when the queue is flushed and acknowledged, bounded by this viewer's own limit. If input is
  // still unacknowledged then, or one was refused meanwhile, control stays here and says why.
  let flushed = true;
  for (let waited = 0; pumping || queue.length; waited += 25) {
    if (waited >= flushLimitMs) { flushed = false; break; }
    await pause(25);
  }
  if (stopped) return;
  if (!flushed || failedInputs !== acknowledgedFailures) {
    returning = false;
    show("held");
    cancel.disabled = false;
    submit.disabled = false;
    if (!flushed) {
      status.textContent = "Input is still being sent. Wait a moment, then choose Return control again.";
    } else {
      acknowledgedFailures = failedInputs;
      submit.textContent = "Return control without that input";
      status.textContent = "Some input has not reached the page. Re-enter it if needed before returning control.";
    }
    return;
  }
  status.textContent = GENERIC ? "Returning browser control…" : "Verifying sign-in…";
  let returned = false;
  try {
    const response = await fetch("return",{method:"POST",headers:{"Content-Type":"application/json"},body:"{}"});
    if (response.status === 425) {
      returning = cancel.disabled = false;
      show(before);
      status.textContent = "";
      setReady(false);
      return;
    }
    returned = response.ok;
  } catch {}
  stop("");
  if (returned) {
    status.textContent = "";
    if (GENERIC && !CONTINUE) {
      notice("브라우저 제어권이 반환됐습니다","이 탭을 닫고 AI 채팅으로 돌아가세요",true);
    } else {
      notice(GENERIC ? "Browser control returned" : "Sign-in complete",CONTINUE ? "Your connection is being finished. This tab continues to your assistant automatically; keep it open until then." : "You are signed in. Go back to your assistant: you can close this tab.",true);
    }
    if (CONTINUE) location.assign(CONTINUE);
  } else {
    status.textContent = "";
    notice(GENERIC ? "Browser control could not be returned" : "Sign-in could not be verified","Reconnect from your assistant to sign in again.");
    if (CONTINUE) setTimeout(() => location.assign(CONTINUE), 2500);
  }
});
cancel.addEventListener("click",async()=>{
  if (stopped || returning) return;
  returning = true;
  stop("Cancelling sign-in…");
  let cancelled = false;
  try {
    const response = await fetch("cancel",{method:"POST",headers:{"Content-Type":"application/json"},body:"{}"});
    cancelled = response.ok;
  } catch {}
  status.textContent = "";
  notice(cancelled ? "Sign-in cancelled" : "Sign-in session unavailable","Go back to your assistant to reconnect when you are ready.");
  if (CONTINUE) setTimeout(() => location.assign(CONTINUE),2500);
});
window.addEventListener("pagehide",()=>stop(""));
void connect();
void checkReadiness();
`;
// `continueUrl` (a fixed same-origin path) sends this tab on to finish the OAuth connection after a hand-back.
// Without it the viewer keeps its original messages.
export const loginScriptFor=(continueUrl=null,generic=false)=>{
  if(continueUrl!==null&&!/^\/(?!\/)[A-Za-z0-9\/?=&._-]{1,64}$/u.test(continueUrl))throw Error("Invalid continuation path");
  return loginScriptSource.replace("__VIEWER_HEARTBEAT__",String(viewerHeartbeatMs))
    .replace("__CONTINUE__",continueUrl===null?"null":JSON.stringify(continueUrl))
    .replace("__GENERIC__",String(generic));
};
export const loginScript=loginScriptFor(null);
