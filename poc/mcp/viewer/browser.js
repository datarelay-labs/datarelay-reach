// The pictures of a browser come as one stream of JPEG frames, and each input goes by itself, bound to the stream it was aimed at.
// Shown when a click or key has been on its way for a while, so the person knows it was taken and is not lost.
const sending = "Sending your input to the sign-in page…";
const streamSilenceMs = __VIEWER_HEARTBEAT__ * 3;
let pumping = false, composing = false, frameRequest;
const tabs = GENERIC ? document.getElementById("tabs") : null;
const tabOrigin = GENERIC ? document.getElementById("tab-origin") : null;
const ask = (path,init) => fetch(path,init);
const noted = null;
let switching = false, acknowledgedStream = null, tabOptions = "";
let pointerTimer, recentPoint, pointerEpoch = 0;
// Set when a click was dropped as out of date: keys and text wait until the person clicks again, so they cannot land in whichever field was focused before.
// A new click clears it when queued; if that click is dropped too, it is set again and everything queued behind it is dropped with it.
// The same holds for a click, Tab, Enter or another key that moves the focus when nobody can say what became of it.
let needsClick = false;
const movesFocus = action => action.kind === "click" || (action.kind === "key" && ["Tab","Shift+Tab","Enter","Escape"].includes(action.key));
// A preview is showing at the product (sent, not yet committed or cleared). A commit that never arrives must not leave it there.
let previewing = false, previewSeq = 0;
let viewportTimer, lastViewport = "", viewportBlockedUntil = 0;
const queue = [];
const keys = new Set(["Tab","Shift+Tab","Enter","Escape","Backspace","Delete",
  "ArrowLeft","ArrowRight","ArrowUp","ArrowDown","Home","End","Control+a","Shift+ArrowLeft","Shift+ArrowRight","Shift+Home","Shift+End"]);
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
  if (stopped || returning || switching || !mine() || viewportTimer || !stage.clientWidth || !stage.clientHeight) return;
  const want = desiredViewport();
  if (want.width + "x" + want.height === lastViewport || Date.now() < viewportBlockedUntil) return;
  viewportTimer = setTimeout(async () => {
    viewportTimer = null;
    if (stopped || returning || switching || !mine()) return;
    const now = desiredViewport();
    const key = now.width + "x" + now.height;
    if (key === lastViewport) return;
    lastViewport = key;
    try {
      const response = await fetch("viewport",{method:"POST",headers:{"Content-Type":"application/json",...(LIVE ? {"X-Reach-Page":page} : {})},body:JSON.stringify(now)});
      // 422: this browser has no adjustable viewport; 404: the sign-in ended. Anything else (busy, rejected) is tried again.
      if (!response.ok && response.status !== 422 && response.status !== 404) retryViewport();
    } catch { retryViewport(); }
  },250);
}
// Whoever begins to look on gives the page the shape of this window once, as with control, so that both see the same. Reach waits for the
// AI's running request with it. A window that is changed later changes only the picture.
let fitting = false, fitted = "";
async function fitWatched() {
  const shape = geometry && geometry.width + "x" + geometry.height;
  if (!LIVE || stopped || resting || control !== "watching" || fitting || !shape || shape === fitted || !stage.clientWidth || !stage.clientHeight) return;
  fitting = true;
  let later = false;
  try {
    const response = await fetch("viewport",{method:"POST",headers:{"Content-Type":"application/json","X-Reach-Page":page},body:JSON.stringify(desiredViewport())});
    if (response.ok) { await pause(1500); fitted = geometry ? geometry.width + "x" + geometry.height : ""; }
    // Refused for good: the picture is shown as it is.
    else if (response.status !== 409 && response.status !== 502) fitted = shape;
    else later = true;
  } catch { later = true; }
  // The AI was busy all the while. The window asks again by itself: a page that stands still brings no picture that would remind it.
  if (later) await pause(3000);
  fitting = false;
  if (later) void fitWatched();
}
window.addEventListener("resize",scheduleViewport);
if (typeof ResizeObserver !== "undefined") new ResizeObserver(scheduleViewport).observe(stage);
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
async function paintFrames(frame) {
  const {stream,sequence,request} = frame;
  await present({...frame,type:"image/jpeg",over:() => request !== frameRequest || request.signal.aborted,shown:() => {
    scheduleViewport();
    void fitWatched();
    if (stream && !request.watching && !request.paintReported) {
      request.paintReported = true;
      requestAnimationFrame(() => requestAnimationFrame(() => void acknowledge(stream,sequence,request)));
    }
  }});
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
      void paintFrames({bytes,width,height,sequence,stream,request});
    }
  } finally {
    await reader.cancel().catch(()=>{});
    reader.releaseLock();
  }
}
async function connect() {
  while (!stopped) {
    if (resting) { await pause(250); continue; }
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
      const response = await fetch("stream",{cache:"no-store",signal:request.signal,...(page ? {headers:{"X-Reach-Page":page}} : {})});
      const view = LIVE ? response.headers.get("x-reach-view") : null;
      if (view === "elsewhere") { elsewhere(); return; }
      if (LIVE && (response.status === 404 || response.status === 403)) {
        await look();
        if (!stopped) await pause(1000);
        continue;
      }
      if (LIVE && response.ok) {
        request.watching = view === "watch";
        if (!asking && !returning) await look();
        // Control moved between the two answers: the picture is asked for again.
        if (stopped || !asking && !returning && request.watching === mine()) continue;
      }
      if ((response.status === 404 || response.status === 403) && !returning) {
        stop("");
        notice("This sign-in session has ended",GENERIC ? "Start the sign-in again from Applications in Reach, or ask your AI client for a new link." : "Go back to your assistant and connect again to start a new sign-in.");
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
    if (!stopped && resting) continue;
    // Control moving ends one picture and begins another: that is not a lost connection.
    if (!stopped && LIVE && Date.now() < movedUntil) await pause(150);
    else if (!stopped && !returning) {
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
      const {epoch,viewerStream,preview,long,...inputAction} = action;
      const headers = {"Content-Type":"application/json",...inputId()};
      if (viewerStream) headers["X-ISOC-Viewer-Stream"] = viewerStream;
      const response = await fetch("input",{signal:inputSignal(),method:"POST",headers,body:JSON.stringify(inputAction)});
      if (response.status === 404 && LIVE) { lose(action.kind); void look().catch(() => {}); return false; }
      if (response.status === 404) { stop(""); notice("This sign-in session has ended",GENERIC ? "Start the sign-in again from Applications in Reach, or ask your AI client for a new link." : "Go back to your assistant and connect again to start a new sign-in."); return false; }
      if (response.ok) {
        if (action.kind === "compose") return true;
        if (action.kind === "move") {
          const {cursor} = await response.json();
          if (epoch === pointerEpoch && viewerStream === acknowledgedStream && !stopped) screen.dataset.cursor = cursor;
        } else status.textContent = response.status === 202 ? "The window closed after your last input. Check the screen before continuing." : "";
        return true;
      }
      if (unanswered(response)) throw Error("No answer");
      // 412: the server found the picture or its geometry changed since the person aimed. Such a click is never replayed:
      // the person aims again at what is on screen now, and what was typed behind it would land in the wrong place, so it
      // is dropped too. (409 means the server has not yet registered the painted picture; the server re-checks the picture
      // and its geometry on every attempt, so asking again cannot land a click on a different picture.)
      if (action.kind === "move" && response.status === 412) return false;
      if (action.kind === "click" && response.status === 412) {
        return holdUntilClick("The screen changed, so your click was not sent. Click again.",null);
      }
      // 410: the page it was meant for has gone on, by the person's own sign-in as a rule. It was not carried out, and nothing is missing.
      if (response.status === 410) return ["move","compose"].includes(action.kind) ? false : holdUntilClick("The page changed before that arrived, so it was not sent.",null);
      // A preview is tried once: it is replaced by the next one, and waiting to retry it would only hold up the commit behind it.
      if (response.status !== 409 || action.kind === "compose") break;
    } catch (error) {
      if (error?.name === "TimeoutError" || ["text","key","scroll"].includes(action.kind) && !movesFocus(action)) return holdUntilClick("Reach could not confirm your last input. Check the screen before continuing.",action.kind);
      break;
    }
    await pause(150);
  }
  if (!stopped && movesFocus(action)) {
    return holdUntilClick("Reach could not confirm your last click or key. Look at the screen, click where you want to go on, then type.",action.kind);
  }
  if (action.kind !== "move" && action.kind !== "compose") lose(action.kind);
  if (!stopped && action.kind !== "move" && action.kind !== "compose") status.textContent = "Input was not accepted. Try again.";
  // The text that should have replaced the preview was lost: take the preview back out, unless a newer one has replaced it.
  if (action.kind === "text" && action.preview && action.preview === previewSeq) dropPreview(true);
  return false;
}
// What was entered behind a click or key that did not arrive, or of which nobody knows, is not sent: it would go to
// whatever had the focus before (a password into the name field). The person looks and clicks first.
function holdUntilClick(message,kind) {
  if (kind) lose(kind);
  for (const queued of queue) if (queued.kind !== "move" && queued.kind !== "compose" && (kind || queued.kind === "text")) lose(queued.kind);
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
  try {
    while (queue.length && !stopped) {
      const action = queue.shift();
      if (action.long?.over) continue;
      const ok = await post(action);
      arrived(action.long,Array.from(action.text ?? "").length,ok);
    }
  }
  finally { pumping = false; }
}
function enqueue(action) {
  if (stopped || returning || switching || !mine()) return;
  // Before the person has taken control the pointer only looks. Using the page is taking control of it.
  if (control === "offered") {
    if (action.kind === "move") return;
    takeControl();
  }
  action.viewerStream ??= acknowledgedStream;
  if (tabOrigin && !tabOrigin.hidden && !action.viewerStream) {
    if (action.kind !== "move" && action.kind !== "compose") {
      lose(action.kind);
      status.textContent = "Wait for the sign-in image before entering input.";
    }
    return;
  }
  if (action.kind === "click") { needsClick = false; }
  if (needsClick && action.kind === "compose") return;
  if (needsClick && (action.kind === "text" || action.kind === "key")) {
    lose(action.kind);
    status.textContent = "This was not typed. Click where you want to type, then type again.";
    dropPreview();
    return;
  }
  if (action.kind === "compose") { previewing = action.text !== ""; previewSeq++; }
  else if (action.kind === "text") { action.preview = previewing ? previewSeq : 0; previewing = false; }
  const last = queue[queue.length - 1];
  if (action.kind === "text" && last?.kind === "text" && !action.long && !last.long && last.viewerStream === action.viewerStream && last.text.length + action.text.length <= 2000) last.text += action.text;
  else if (action.kind === "move" && last?.kind === "move") queue[queue.length - 1] = action;
  // A click moves the pointer itself, so a pointer move still waiting in front of it would only delay it.
  else if (action.kind === "click" && last?.kind === "move") queue[queue.length - 1] = action;
  else if (action.kind === "compose" && last?.kind === "compose") queue[queue.length - 1] = action;
  else if (queue.length < 500) queue.push(action);
  else {
    if (action.kind !== "move" && action.kind !== "compose") {
      lose(action.kind);
      status.textContent = "Input is backed up. Wait a moment, then try again.";
    }
    return false;
  }
  void pump();
  return true;
}
// A sign-in accepts printable text only: line breaks, tabs and other control characters are dropped here (a pasted password
// often carries a trailing newline). In a page of the application lines and tabs are part of the text.
function sendText(raw) {
  const text = LIVE ? String(raw).replace(/\r\n?/gu,"\n").replace(/[\u0000-\u0008\u000b-\u001f\u007f-\u009f]/gu,"") :
    String(raw).replace(/[\u0000-\u001f\u007f-\u009f]/gu,"");
  const parts = partsOf(text), long = parts.length > 1 ? longText(Array.from(text).length) : undefined;
  for (const part of parts) if (!enqueue({kind:"text",text:part,...(long ? {long} : {})})) { arrived(long,0,false,false); break; }
}
function flushCapture() {
  const value = capture.value;
  capture.value = "";
  if (value) sendText(value);
}
let movedUntil = 0;
// Control went one way or the other: what was meant for the page as it was is not sent any more, and the person begins anew.
function entered(next,before) {
  if (!LIVE) return;
  movedUntil = Date.now() + 8000;
  if (!mine()) {
    queue.length = 0;
    acknowledgedStream = null;
    needsClick = previewing = composing = false;
    submit.disabled = true;
    capture.value = input.value = "";
    clearPointer();
    if (tabs) { tabOptions = ""; document.getElementById("tab-choices").hidden = true; }
  } else if (before !== "offered" && before !== "held" && before !== "returning") lastViewport = "";
  cancel.disabled = !mine();
  if (signingIn !== null) cancel.hidden = !signingIn;
}
// No more pictures for now; the page asks again when it is looked at.
function rest() {
  clearTimeout(pointerTimer);
  queue.length = 0;
  frameRequest?.abort();
}
function wake() { movedUntil = Date.now() + 8000; }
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
  if (!mine()) return;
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
  if (!mine()) return;
  event.preventDefault();
  enqueue({kind:"scroll",pixels:Math.round(Math.max(-1600,Math.min(1600,event.deltaY)))});
},{passive:false});
document.getElementById("input").addEventListener("submit",event=>{
  event.preventDefault();
  if (stopped || returning || !mine() || !input.value) return;
  const text = input.value;
  input.value = "";
  sendText(text);
});
function setReady(ready,loadIssue=false,retry=0) {
  submit.disabled = !ready || switching || returning || stopped || !mine();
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
    if (!returning && !switching && mine()) {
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
// Hands control back. True once the AI has it.
async function giveBack() {
  if (stopped || returning || switching || !mine()) return false;
  if (composing) {
    status.textContent = "Finish entering text before returning control.";
    return false;
  }
  flushCapture();
  const before = control;
  returning = true;
  show("returning");
  submit.disabled = cancel.disabled = true;
  if (!await drained(() => pumping || queue.length)) return false;
  status.textContent = GENERIC ? "Returning browser control…" : "Verifying sign-in…";
  let returned = false;
  try {
    const response = await fetch("return",{method:"POST",headers:{"Content-Type":"application/json"},body:"{}"});
    if (response.status === 425) {
      returning = cancel.disabled = false;
      show(before);
      status.textContent = "";
      setReady(false);
      return false;
    }
    returned = response.ok;
  } catch {}
  if (LIVE) {
    returning = false;
    status.textContent = "";
    if (returned) {
      show("watching");
      status.textContent = watchingNow;
    } else {
      // The session itself says what is left of it.
      await look().catch(() => {});
      if (!stopped) status.textContent = "Reach could not confirm that control was returned. The toolbar says who has it.";
    }
    return returned;
  }
  stop("");
  if (returned) {
    status.textContent = "";
    if (GENERIC && !CONTINUE) {
      notice("Control returned","You can close this tab and go back to your AI chat.",true);
    } else {
      notice(GENERIC ? "Browser control returned" : "Sign-in complete",CONTINUE ? "Your connection is being finished. This tab continues to your assistant automatically; keep it open until then." : "You are signed in. Go back to your assistant: you can close this tab.",true);
    }
    if (CONTINUE) location.assign(CONTINUE);
  } else {
    status.textContent = "";
    notice(GENERIC ? "Browser control could not be returned" : "Sign-in could not be verified","Reconnect from your assistant to sign in again.");
    if (CONTINUE) setTimeout(() => location.assign(CONTINUE), 2500);
  }
  return false;
}
const ending = document.getElementById("ending");
cancel.addEventListener("click",()=>{ if (!stopped && !returning) { openMore(false); ending.showModal(); } });
document.getElementById("ending-stay").addEventListener("click",()=>{ ending.close(); capture.focus({preventScroll:true}); });
document.getElementById("ending-cancel").addEventListener("click",async()=>{
  ending.close();
  if (stopped || returning) return;
  returning = true;
  stop("Cancelling sign-in…");
  let cancelled = false;
  try {
    const response = await fetch("cancel",{method:"POST",headers:{"Content-Type":"application/json"},body:"{}"});
    cancelled = response.ok;
  } catch {}
  status.textContent = "";
  notice(cancelled ? "Sign-in cancelled" : "Sign-in session unavailable",cancelled ? "Nothing of this sign-in was saved. Start it again from the application in Reach, or ask your AI client." :
    "Reach could not confirm that the sign-in was cancelled. The application's page in Reach shows its state.");
  if (CONTINUE) setTimeout(() => location.assign(CONTINUE),2500);
});
void connect();
void checkReadiness();
if (LIVE) void follow();
