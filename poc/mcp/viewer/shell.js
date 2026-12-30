"use strict";
// The viewer of Reach: one page for a browser and for a desktop, for whoever signs in, acts, or looks on while the AI works.
// This part is the same for both: who has control, what may be done now, the picture's place and what is said when it ends.
// The part after it brings the pictures and sends the input. It has ask(path, init), giveBack(), rest(), wake() and entered(next).
const CONTINUE = __CONTINUE__;
const GENERIC = __GENERIC__;
// A live session goes on after control is returned: the page goes on watching. Without one the page ends with the hand-back.
const LIVE = __LIVE__;
const DESKTOP = __DESKTOP__;
const stage = document.getElementById("stage");
const screen = document.getElementById("screen");
const capture = document.getElementById("capture");
const input = document.getElementById("text");
const status = document.getElementById("status");
const submit = document.getElementById("return");
const cancel = document.getElementById("cancel");
const readiness = document.getElementById("readiness");
const readyText = document.getElementById("ready-text") ?? readiness;
const bar = document.getElementById("bar");
const controlLabel = document.getElementById("control");
const take = document.getElementById("take");
const more = document.getElementById("more");
const leave = document.getElementById("leave");
const pause = ms => new Promise(resolve => setTimeout(resolve,ms));
const page = LIVE ? crypto.randomUUID() : null;
let attempt = null;
const attemptHeaders = () => ({"x-reach-page":page,"x-viewer-attempt":attempt});
// Reach answers every input within 30 seconds. When nothing came by then the answer is lost, and the queue behind it settles.
const inputSignal = () => AbortSignal.timeout(35000);
// When a connection breaks before the answer, the browser sends the request again by itself. Reach knows it by this and does
// not carry it out twice. No answer from Reach (502 or 504) means the same as none at all: nobody knows.
const inputId = () => ({"x-reach-input":crypto.randomUUID()});
const unanswered = response => response.status === 502 || response.status === 504;
let stopped = false, returning = false, frameUrl, geometry;
// "offered": the AI is paused and the person has not said yet that they want to use the page. "watching": the AI has control and
// nothing done here reaches the page. "away": the person has control in another window.
let control = LIVE ? "watching" : "offered";
let activity = null, keeps = null, asking = false, resting = false, issued = 0, applied = 0;
const controlText = {offered:"AI is paused",held:"Your control",returning:"Returning control",watching:"AI control",
  taking:"Taking control",away:"Your control, other window"};
const mine = () => control === "offered" || control === "held";
// Longer than an input waits for its answer: whoever returns control is asked about a lost one the first time.
const flushLimitMs = 40000;
let failedInputs = 0, acknowledgedFailures = 0;
// A long text goes in parts, each cut between two characters as a person sees them. When one does not arrive the rest is not
// sent, and the page says how much of the text is there.
let unfinished = "";
const partsOf = text => textParts(text,512) ?? Array.from(text);
const longText = total => ({total,arrived:0,over:false});
function arrived(long,count,ok,tried = true) {
  if (!long || long.over) return;
  if (ok) {
    long.arrived += count;
    status.textContent = long.arrived < long.total ? long.arrived + " of " + long.total + " characters so far." : "All " + long.total + " characters arrived.";
    return;
  }
  long.over = true;
  // Of a text that waited behind a cut one nothing was sent: the cut one is the one to look for.
  if (tried || !unfinished) unfinished = long.arrived + " of " + long.total + " characters arrived for certain. Look at the picture before you go on.";
  status.textContent = unfinished;
}
async function drained(pending) {
  // What was typed just before the hand-back must reach the product first.
  // The wait ends when the queue is flushed and acknowledged, bounded by this viewer's own limit. If input is
  // still unacknowledged then, or one was refused meanwhile, control stays here and says why.
  let flushed = true;
  for (let waited = 0; pending(); waited += 25) {
    if (waited >= flushLimitMs) { flushed = false; break; }
    await pause(25);
  }
  if (stopped) return false;
  if (!flushed || failedInputs !== acknowledgedFailures) {
    returning = false;
    show("held");
    if (cancel) cancel.disabled = false;
    submit.disabled = false;
    if (!flushed) {
      status.textContent = "Input is still being sent. Wait a moment, then choose Return control again.";
    } else {
      acknowledgedFailures = failedInputs;
      submit.textContent = "Return control without that input";
      status.textContent = unfinished || "Some input has not reached the " + (DESKTOP ? "desktop" : "page") + ". Re-enter it if needed before returning control.";
    }
    return false;
  }
  return true;
}
function show(next = control, link = bar.dataset.link) {
  const before = control;
  control = next;
  bar.dataset.control = next;
  bar.dataset.link = link;
  controlLabel.textContent = link === "lost" ? "Reconnecting" : next === "watching" && activity ? activity : controlText[next];
  if (LIVE) {
    take.disabled = next === "taking" || asking;
    capture.disabled = input.disabled = !mine();
    if (!mine() && more.getAttribute("aria-expanded") === "true") openMore(false);
  }
  // While the last input is on its way we still own the queue and any warning about it.
  if (before === "returning" && next === "watching") applied = ++issued;
  if (before !== next && next !== "returning") {
    if (LIVE && !mine()) {
      failedInputs = acknowledgedFailures = 0;
      unfinished = "";
      submit.textContent = "Return control";
    }
    entered(next,before);
  }
}
function takeControl() {
  if (stopped || returning || control !== "offered") return;
  show("held");
}
// Asks for control. The AI's running request ends first; the session says when control has moved, or why it has not.
async function askControl() {
  if (stopped || asking || returning) return;
  attempt = crypto.randomUUID();
  asking = true;
  show("taking");
  status.textContent = "Waiting for the AI's running request to finish. It is not cancelled.";
  let refused = null;
  try {
    const response = await ask("take",{method:"POST",headers:{...attemptHeaders(),"Content-Type":"application/json"},body:"{}"});
    if (!response.ok) refused = response.status === 409 ? (await response.json().catch(() => ({}))).refused ?? "unavailable" : "unavailable";
  } catch { refused = "unavailable"; }
  asking = false;
  // What was asked before this answer tells of the time before control moved.
  applied = ++issued;
  if (stopped || !attempt) return;
  if (refused) refuse(refused);
  else await look();
}
function refuse(reason) {
  show("watching");
  status.textContent = reason === "busy" ? "The AI's request is still running, so control stayed with the AI. Try again in a moment." :
    reason === "access" ? "Your account may watch but not take control." : "Control could not be taken. The AI still has it.";
}
take.addEventListener("click",()=>{
  if (control === "watching" || control === "away") { void askControl(); return; }
  takeControl();
  capture.focus({preventScroll:true});
});
function openMore(open) { more.setAttribute("aria-expanded",String(open)); if (open) input.focus(); }
more.addEventListener("click",()=>openMore(more.getAttribute("aria-expanded") !== "true"));
window.addEventListener("keydown",event=>{
  if (event.key !== "Escape" || event.target === capture) return;
  if (more.getAttribute("aria-expanded") === "true") { openMore(false); more.focus(); }
  if (addressToggle.getAttribute("aria-expanded") === "true") { expandAddress(false); addressToggle.focus(); }
});

// What the picture is of: the address of a page, or the name of a desktop.
const target = (GENERIC ? document.getElementById("tab-origin") : null) || document.getElementById("target");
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
  if (target.title === origin && !target.hidden) return;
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

// The frame keeps the picture's aspect ratio and is as large as the window allows; pointer mapping uses this box. A window that
// only watches changes nothing but this.
function fit() {
  if (!geometry) return;
  // Layout size in CSS pixels (clientWidth), not the on-screen rectangle: they differ when the page is zoomed.
  const width = stage.clientWidth, height = stage.clientHeight;
  if (!width || !height) return;
  screen.style.width = Math.max(1,Math.floor(Math.min(width,height * geometry.width / geometry.height))) + "px";
}
window.addEventListener("resize",fit);
if (typeof ResizeObserver !== "undefined") new ResizeObserver(fit).observe(stage);
// Only the newest picture waits, and one that is over by the time it is decoded is not shown.
let nextFrame = null, rendering = false;
async function present(frame) {
  nextFrame = frame;
  if (rendering) return;
  rendering = true;
  try {
    while (nextFrame && !stopped) {
      const {bytes,type,width,height,over,shown} = nextFrame;
      nextFrame = null;
      const url = URL.createObjectURL(new Blob([bytes],{type}));
      const image = new Image();
      image.src = url;
      try { await image.decode(); }
      catch { URL.revokeObjectURL(url); continue; }
      if (stopped || over()) {
        URL.revokeObjectURL(url);
        continue;
      }
      // The picture already decoded above is shown by changing the source of the element that is on the page. Swapping
      // the element itself would remove the one a button went down on, and the browser sends no click for a press whose
      // starting element is gone: a click that spans a new picture would be lost without a word.
      screen.src = url;
      geometry = {width:width ?? image.naturalWidth,height:height ?? image.naturalHeight};
      fit();
      if (frameUrl) URL.revokeObjectURL(frameUrl);
      frameUrl = url;
      shown();
      // What was said while there was no picture has no meaning beside one.
      if (bar.dataset.link === "new" && LIVE || status.textContent === waitingForImage || status.textContent === reconnecting) status.textContent = "";
      show(control,"live");
    }
  } finally { rendering = false; }
}
const watchingNow = "Control returned. You are watching; nothing you do here reaches the " + (DESKTOP ? "desktop." : "page.");
const waitingForImage = DESKTOP ? "Viewer connected. Waiting for the first picture of the desktop…" : LIVE ? "Viewer connected. Waiting for the first picture…" : "Viewer connected. Waiting for the first sign-in image…";
const reconnecting = DESKTOP ? "Reconnecting to the desktop…" : LIVE ? "Reconnecting to the browser…" : "Reconnecting to the sign-in screen…";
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

const again = document.getElementById("again");
again.addEventListener("click",()=>location.reload());
// What stands in place of the picture once it is over. `reopen` names the button that shows the session here again.
function notice(title,text,returned=false,reopen=null) {
  const warning = document.getElementById("address-warning");
  warning.hidden = !GENERIC || LIVE || returned;
  if (!warning.hidden) warning.textContent = __ADDRESS_WARNING__.replace("REACH_HOST",location.host);
  if (GENERIC && !LIVE && returned && !CONTINUE) document.getElementById("notice").lang = "ko";
  bar.hidden = true;
  document.getElementById("work").hidden = true;
  document.getElementById("notice-title").textContent = title;
  document.getElementById("notice-text").textContent = text;
  document.getElementById("notice").hidden = false;
  again.hidden = !reopen;
  if (reopen) again.textContent = reopen;
  // While this tab goes on to finish a connection there is nothing to choose.
  document.getElementById("portal").hidden = Boolean(CONTINUE);
}
function stop(message) {
  stopped = true;
  nextFrame = null;
  rest();
  if (frameUrl) URL.revokeObjectURL(frameUrl);
  screen.removeAttribute("src");
  input.value = capture.value = "";
  input.disabled = capture.disabled = submit.disabled = true;
  if (cancel) cancel.disabled = true;
  status.textContent = message;
}
const what = DESKTOP ? "desktop" : "application";
const endings = {
  idle:["Session closed","Nobody used it for a while, so Reach closed it. Your AI client opens the " + what + " again when it needs it."],
  expired:["Session expired","The time for it ran out. Ask your AI client to open the " + what + " again, then sign in."],
  work_ended:["Work ended","The Work this session belonged to has ended. Its " + what + " was closed with it."],
  closed:["Session closed","This " + what + " was closed in its Work. Ask your AI client to open it again."],
  access:["No access","Your account may no longer use this " + what + ". Your Reach administrator can tell you why."],
  returned:["Control returned","Your AI client goes on from here. You can close this tab."],
  lost:["Disconnected","The connection to the " + what + " ended by itself. Ask your AI client to open it again."],
  turned_off:["Remote Desktop is turned off by an administrator.","You can close this tab."],
  restart:["Reach is restarting","Open Reach again in a minute."],
  gone:["This viewer has ended","The session is over, or you are signed out of Reach. Open Reach to see what is open."]
};
function finish(reason) {
  if (stopped) return;
  stop("");
  const [title,text] = endings[reason] ?? endings.gone;
  notice(title,text);
}
function elsewhere() {
  if (stopped) return;
  stop("");
  notice("Open in another window","This session is shown in another window of yours now.",false,"Show it here");
}

// What the session itself says, once a second: who has control, whether a request of the AI runs, and why it ended.
function acceptState(order,state) {
  if (stopped || order < applied || noted?.(state) === false) return false;
  applied = order;
  return true;
}
async function look() {
  const order = ++issued;
  const response = await ask("state",{cache:"no-store"});
  if (stopped || order < applied) return;
  if (response.status === 404 || response.status === 403 || response.status === 400) { finish("gone"); return; }
  if (!response.ok) return;
  const state = await response.json();
  if (!acceptState(order,state)) return;
  if (state.ended) { finish(state.ended); return; }
  keeps = state.keeps_s ?? null;
  activity = state.control !== "ai" ? null : state.working ? "AI working" : state.idle_s >= 10 ? "AI idle" : null;
  if (state.origin && control === "watching") showAddress(state.origin);
  // While control goes back the answer to the hand-back says what became of it.
  if (returning || asking) return;
  if (state.control !== "taking") attempt = null;
  if (state.control === "ai") {
    if (control === "taking" && state.refused) refuse(state.refused);
    else show("watching");
  } else if (state.control === "taking") show("taking");
  else if (state.control === "person") {
    if (!state.mine) show("away");
    else if (control === "taking") { status.textContent = ""; show("held"); capture.focus({preventScroll:true}); }
    else if (!mine()) show("offered");
  }
}
async function follow() {
  while (!stopped) {
    if (!resting) await look().catch(() => {});
    await pause(control === "taking" ? 200 : 1000);
  }
}
// Nobody sees the picture of a hidden window that only watches: none is asked for.
function visible() {
  if (!LIVE || stopped) return;
  const hidden = document.hidden && control === "watching";
  if (hidden === resting) return;
  resting = hidden;
  if (hidden) rest(); else { wake(); void look().catch(() => {}); }
}
document.addEventListener("visibilitychange",visible);

// Leaving. To stop watching ends this window's picture and nothing else. Whoever has control says what becomes of it: it never
// goes to the AI by a window being closed.
function shut(title,text) {
  stop("");
  notice(title,text,true,"Open viewer");
  // Only a window that was opened by another page can close itself.
  window.close();
}
async function closeViewer() {
  if (stopped) return;
  if (control === "taking" && !attempt) { shut("Viewer closed","Another window requested control."); return; }
  if (control === "taking") {
    try {
      const order = ++issued;
      let response = await tellLeft(true);
      // The driver may have changed while the withdrawal was in flight.
      if (response.status === 409) response = await ask("state",{cache:"no-store"});
      if (!response.ok) throw Error();
      const state = await response.json();
      if (!acceptState(order,state)) throw Error();
      if (state.ended) { finish(state.ended); return; }
      attempt = null;
      if (state.control === "person") show(state.mine ? "held" : "away");
      else if (state.control === "ai") show("watching");
      else throw Error();
    } catch {
      status.textContent = "Reach could not confirm who has control. Check the toolbar before closing.";
      return;
    }
  }
  if (mine() || returning) {
    document.getElementById("leave-text").textContent = "The AI is paused while you have control. Closing this window does not give it back." +
      (keeps ? " If you keep the AI paused, the session ends by itself in about " + Math.max(1,Math.round(keeps / 60)) + " minutes." : "");
    leave.showModal();
    return;
  }
  if (control === "away") { shut("Viewer closed","You have control in another window."); return; }
  shut("Viewer closed","The AI goes on with its work. The session, its pages and your sign-in stay as they are.");
}
document.getElementById("close").addEventListener("click",closeViewer);
document.getElementById("leave-stay").addEventListener("click",()=>leave.close());
document.getElementById("leave-return").addEventListener("click",async()=>{
  leave.close();
  if (await giveBack()) shut("Control returned and viewer closed","The AI goes on from here. Open the viewer again whenever you want to look.");
  else if (!stopped && !status.textContent) status.textContent = "The page is not ready for the AI yet. Finish the sign-in first, or keep the AI paused.";
});
document.getElementById("leave-pause").addEventListener("click",async()=>{
  leave.close();
  try {
    const response = await tellLeft();
    if (!response.ok || (DESKTOP && (await response.json()).status !== "OK")) throw Error();
  } catch {
    await look().catch(() => {});
    status.textContent = "Reach could not confirm who has control. Check the toolbar before closing.";
    return;
  }
  shut("Viewer closed, the AI is paused","You still have control. Open the viewer again to go on, or to return control to the AI.");
});
const tellLeft = (withdraw = false) => ask("leave",{method:"POST",keepalive:true,headers:{"Content-Type":"application/json",...(withdraw ? {...attemptHeaders(),"x-viewer-withdraw":"1"} : {})},body:"{}"});
submit.addEventListener("click",()=>giveBack());
window.addEventListener("beforeunload",event=>{ if (LIVE && !stopped && control === "held") event.preventDefault(); });
window.addEventListener("pagehide",()=>{
  if (LIVE && !stopped && (control === "held" || (control === "taking" && attempt))) void tellLeft(control === "taking").catch(() => {});
  stop("");
});
// A window the browser brings back from its memory starts anew.
window.addEventListener("pageshow",event=>{ if (event.persisted) location.reload(); });
