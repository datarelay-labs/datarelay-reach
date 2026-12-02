// Fixed viewer assets. The authenticated human sees the native sign-in page.
// The script retains no frame, login input, or credential history.
export const loginHtml=`<!doctype html>
<html lang="en">
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Stellar Cyber sign-in</title>
<link rel="stylesheet" href="view.css">
<main>
  <h1>Stellar Cyber sign-in</h1>
  <p>Sign in to the product below, including any verification step. Then return control to the assistant.</p>
  <img id="screen" alt="Stellar Cyber browser" tabindex="0">
  <form id="input">
    <label for="text">Type into the focused product field</label>
    <input id="text" type="password" autocomplete="off" spellcheck="false">
    <button>Send text</button>
  </form>
  <button id="return" type="button">Return control</button>
  <p id="status" role="status"></p>
</main>
<script src="view.js"></script>
</html>`;

export const loginCss=`
:root { color-scheme: light dark; font-family: system-ui,sans-serif; }
body { margin: 0; padding: 1rem; }
main { max-width: 1280px; margin: auto; }
#screen { display: block; width: 100%; border: 1px solid; background: #eee; }
#screen:focus { outline: 3px solid #4386ff; outline-offset: 2px; }
form { display: flex; flex-wrap: wrap; gap: .5rem; margin: 1rem 0; align-items: center; }
button, input { font: inherit; padding: .45rem .65rem; }
`;

const loginScriptSource=`
"use strict";
const CONTINUE = __CONTINUE__;
const screen = document.getElementById("screen");
const input = document.getElementById("text");
const status = document.getElementById("status");
const submit = document.getElementById("return");
let stopped = false, busy = false, frameUrl, timer, frameRequest;
const keys = new Set(["Tab","Shift+Tab","Enter","Escape","Backspace","Delete",
  "ArrowLeft","ArrowRight","ArrowUp","ArrowDown","Home","End"]);
function stop(message) {
  stopped = true;
  clearTimeout(timer);
  frameRequest?.abort();
  if (frameUrl) URL.revokeObjectURL(frameUrl);
  screen.removeAttribute("src");
  input.value = "";
  input.disabled = submit.disabled = true;
  status.textContent = message;
}
async function refresh() {
  if (stopped) return;
  try {
    if (!busy) {
      frameRequest = new AbortController();
      const response = await fetch("frame",{cache:"no-store",signal:frameRequest.signal});
      if (response.status === 404) return stop("The sign-in session has ended.");
      if (response.ok) {
        const bytes = await response.blob();
        if (stopped) return;
        const next = URL.createObjectURL(bytes);
        if (frameUrl) URL.revokeObjectURL(frameUrl);
        frameUrl = next;
        screen.src = next;
      }
    }
  } catch {}
  if (!stopped) timer = setTimeout(refresh,500);
}
async function send(action) {
  if (stopped || busy) return;
  busy = true;
  try {
    const response = await fetch("input",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify(action)});
    if (response.status === 404) return stop("The sign-in session has ended.");
    status.textContent = response.ok ? "" : "Input was not accepted. Try again.";
  } catch { status.textContent = "Input was not accepted. Try again."; }
  finally { busy = false; }
}
screen.addEventListener("click",event=>{
  const bounds = screen.getBoundingClientRect();
  if (!screen.naturalWidth || !screen.naturalHeight) return;
  const rawX = Math.floor((event.clientX - bounds.left) * screen.naturalWidth / bounds.width);
  const rawY = Math.floor((event.clientY - bounds.top) * screen.naturalHeight / bounds.height);
  const x = Math.min(screen.naturalWidth - 1,Math.max(0,rawX));
  const y = Math.min(screen.naturalHeight - 1,Math.max(0,rawY));
  screen.focus();
  void send({kind:"click",x,y});
});
screen.addEventListener("keydown",event=>{
  const key = event.shiftKey && event.key === "Tab" ? "Shift+Tab" : event.key;
  if (event.ctrlKey || event.metaKey || event.altKey || !keys.has(key)) return;
  event.preventDefault();
  void send({kind:"key",key});
});
screen.addEventListener("wheel",event=>{
  event.preventDefault();
  void send({kind:"scroll",pixels:Math.round(Math.max(-1600,Math.min(1600,event.deltaY)))});
},{passive:false});
document.getElementById("input").addEventListener("submit",event=>{
  event.preventDefault();
  if (stopped || busy || !input.value) return;
  const text = input.value;
  input.value = "";
  void send({kind:"text",text});
});
submit.addEventListener("click",async()=>{
  if (stopped || busy) return;
  stop("Returning control\u2026");
  let returned = false;
  try {
    const response = await fetch("return",{method:"POST",headers:{"Content-Type":"application/json"},body:"{}"});
    returned = response.ok;
  } catch {}
  if (returned) {
    status.textContent = CONTINUE ? "Control returned. Continuing your connection\u2026" : "Control returned. Continue in your assistant.";
    if (CONTINUE) location.assign(CONTINUE);
  } else {
    status.textContent = "Native sign-in could not be verified. Reconnect from your assistant.";
    if (CONTINUE) setTimeout(() => location.assign(CONTINUE), 2500);
  }
});
window.addEventListener("pagehide",()=>stop(""));
void refresh();
`;
// `continueUrl` (a fixed same-origin path) sends this tab on to finish the OAuth connection after a hand-back.
// Without it the viewer keeps its original messages.
export const loginScriptFor=(continueUrl=null)=>{
  if(continueUrl!==null&&!/^\/(?!\/)[A-Za-z0-9\/?=&._-]{1,64}$/u.test(continueUrl))throw Error("Invalid continuation path");
  return loginScriptSource.replace("__CONTINUE__",continueUrl===null?"null":JSON.stringify(continueUrl));
};
export const loginScript=loginScriptFor(null);

