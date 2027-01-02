// The pictures of a desktop are asked for one at a time, each newer than the one shown, and the input goes in order under the
// epoch of whoever has control. What the person does here is sent to the desktop; nothing typed is kept, logged or shown again.
const base = location.pathname.replace(/\/+$/,"");
const proof = document.querySelector('meta[name="viewer-proof"]').content;
const ask = (path,init = {}) => fetch(base + "/" + path,{cache:"no-store",credentials:"same-origin",...init,
  headers:{...init.headers,"x-viewer-proof":proof}});
const KEYS = ["Enter","Backspace","Tab","Escape"];
const controls = [input,document.getElementById("send"),...KEYS.map(key => document.getElementById("key-" + key))];
let revision = 0, epoch = 0;
// What went wrong with something the person did stays there until they do the next thing; the next picture does not wipe it.
let trouble = "";
const say = text => { status.textContent = trouble || text; };
const complain = text => { trouble = text; say(text); };
const calm = () => { unfinished = ""; if (trouble) { trouble = ""; status.textContent = ""; } };
const noted = state => {
  if (state.epoch == null) return;
  if (!Number.isSafeInteger(state.epoch) || state.epoch < epoch) return false;
  if (state.epoch > epoch) {
    epoch = state.epoch;
    revision = 0;
    // The picture stays, and is not aimed at before one of this controller has come.
    geometry = null;
  }
};
// To use the picture is to take what was offered.
const acts = () => {
  if (stopped || returning || !mine()) return false;
  if (control === "offered") takeControl();
  return true;
};

async function post(path,body) {
  const response = await ask(path,{signal:path === "input" ? inputSignal() : undefined,method:"POST",headers:{"content-type":"application/json",...(path === "input" ? inputId() : {})},body:body === undefined ? "{}" : JSON.stringify(body)});
  if (!response.ok) return {status:unanswered(response) ? "UNKNOWN" : "VIEWER_UNAVAILABLE"};
  return response.json();
}

// One input at a time and in order, so that a click never overtakes the move before it. Moves that pile up while one is in
// flight are replaced by the latest.
let chain = Promise.resolve(), move = null, losses = 0;
// What the person types on the picture is one line of changes, each made on the one before it. When it is not known that one
// arrived, the ones after it would change something else: they are not sent, and nothing is sent twice.
let line = 0, waiting = false;
const enable = on => { for (const element of controls) element.disabled = !on; };
enable(false);
submit.disabled = true;
const lost = () => {
  losses++;
  waiting = true;
  enable(false);
  line += 1;
  settle();
  complain((unfinished || "Some of what you typed may not have arrived.") + " Wait for a new picture before typing again.");
};
const finishInput = (result,own) => {
  if (result.status === "OK" || result.status === "NOT_SENT") return;
  lose("input");
  if (own !== undefined && result.status !== "NOT_CONTROLLER") { if (own === line) lost(); return; }
  if (result.status === "UNKNOWN") { lost(); return; }
  if (result.status === "NOT_CONTROLLER") say(("Control moved. The toolbar says who has it. " + unfinished).trim());
  else if (result.status === "NOT_READY" || result.status === "VIEWER_UNAVAILABLE") complain("The desktop did not take that. Try again in a moment.");
  else if (result.status === "OUT_OF_BOUNDS") say("That point is outside the desktop.");
};
function send(action,own,long,count = 0) {
  if (!acts()) return;
  const asked = epoch, before = losses;
  // To let go of a key or a button is never dropped: the desktop may have the press whose answer was lost.
  const frees = action.action === "up";
  chain = chain.then(() => (!frees && before !== losses || own !== undefined && own !== line || long?.over ? {status:"NOT_SENT"} : post("input",{epoch:asked,input:action})))
    // No answer: the desktop may have it.
    .catch(() => ({status:"UNKNOWN"})).then(result => {
      arrived(long,count,result.status === "OK",result.status !== "NOT_SENT");
      finishInput(result,own);
    });
}
function sendMove(x,y) {
  // A pointer that passes over what was only offered does not take it.
  if (stopped || returning || control !== "held") return;
  const queued = move !== null;
  move = {x,y};
  if (queued) return;
  const asked = epoch, before = losses;
  chain = chain.then(() => {
    const point = move;
    move = null;
    if (before !== losses) return {status:"OK"};
    return post("input",{epoch:asked,input:{type:"input_pointer",action:"move",x:point.x,y:point.y}});
  }).then(finishInput,() => finishInput({status:"UNKNOWN"}));
}
const button = event => (event.button === 2 ? "right" : event.button === 1 ? "middle" : "left");

// A finger is not a mouse: when it touches it may be about to zoom with a second one. So nothing is pressed until it lifts (a
// click where it touched) or moves (a drag from there), and a gesture the browser takes over presses nothing.
const SLOP = 8;
let finger = null;
const press = (action,p) => send({type:"input_pointer",action,x:p.x,y:p.y,button:"left"});
function drop() {
  if (finger && finger.down) press("up",finger.last);
  finger = null;
}
screen.addEventListener("pointermove",event=>{
  const p = sourcePoint(event);
  if (!p) return;
  if (event.pointerType === "touch") {
    if (!finger || finger.id !== event.pointerId) return;
    if (!finger.down) {
      if (Math.hypot(event.clientX - finger.x,event.clientY - finger.y) < SLOP) return;
      finger.down = true;
      press("down",finger.last);
    }
    finger.last = p;
  }
  sendMove(p.x,p.y);
});
screen.addEventListener("pointercancel",event=>{ if (event.pointerType === "touch") drop(); });
// The keyboard stays with the hidden field: a press on the picture must not take it away, and a phone shows its keyboard only
// for a field that is given the focus by the tap itself. The picture itself is not something to drag away.
screen.addEventListener("mousedown",event=>event.preventDefault());
screen.addEventListener("dragstart",event=>event.preventDefault());
screen.addEventListener("click",()=>{ if (mine()) capture.focus({preventScroll:true}); });
screen.addEventListener("pointerdown",event=>{
  if (more.getAttribute("aria-expanded") === "true") openMore(false);
  if (!mine()) return;
  calm();
  settle();
  const p = sourcePoint(event);
  if (!p) {
    // Control has just come, and what the person aims at is still the AI's last picture.
    if (!geometry) say(waitingForImage);
    return;
  }
  if (event.pointerType === "touch") {
    drop();
    if (event.isPrimary) finger = {id:event.pointerId,x:event.clientX,y:event.clientY,last:p,down:false};
    return;
  }
  capture.focus({preventScroll:true});
  screen.setPointerCapture(event.pointerId);
  event.preventDefault();
  send({type:"input_pointer",action:"down",x:p.x,y:p.y,button:button(event)});
});
screen.addEventListener("pointerup",event=>{
  if (!mine()) return;
  event.preventDefault();
  const p = sourcePoint(event);
  if (!p) return;
  if (event.pointerType === "touch") {
    if (!finger || finger.id !== event.pointerId) return;
    if (finger.down) finger.last = p;
    else press("down",finger.last);
    press("up",finger.last);
    finger = null;
    return;
  }
  send({type:"input_pointer",action:"up",x:p.x,y:p.y,button:button(event)});
});
screen.addEventListener("contextmenu",event=>event.preventDefault());
screen.addEventListener("wheel",event=>{
  if (!mine()) return;
  event.preventDefault();
  const scale = event.deltaMode === 1 ? 40 : event.deltaMode === 2 ? 400 : 1;
  const delta = Math.max(-256,Math.min(255,Math.round(-event.deltaY * scale * 1.2)));
  if (delta === 0) return;
  const p = sourcePoint(event);
  if (p) send({type:"input_pointer",action:"wheel",x:p.x,y:p.y,delta});
},{passive:false});

// Keys the desktop's closed vocabulary has; anything else printable goes as text.
const NAMED = new Set(["Enter","Tab","Escape","Backspace","Delete","ArrowUp","ArrowDown","ArrowLeft","ArrowRight","Space","Home","End",
  "PageUp","PageDown","Insert","AltLeft","AltRight","ControlLeft","ControlRight","MetaLeft","MetaRight","ShiftLeft","ShiftRight"]);
const known = code => NAMED.has(code) || /^Key[A-Z]$/.test(code) || /^Digit[0-9]$/.test(code) || /^F([1-9]|1[0-2])$/.test(code);

// What the keyboard writes in the hidden field, as the desktop has it. An input method builds a syllable by changing what is
// there (with composition events on a laptop, without them on an iPhone), so the desktop is given the difference: a Backspace
// for each character that went and the text that came. The person sees the syllable grow there as it is typed.
let written = [], composing = false;
const tap = (key,own) => send({type:"input_key",action:"press",key,modifiers:[]},own);
capture.addEventListener("compositionstart",()=>{ composing = true; });
capture.addEventListener("compositionend",()=>{ composing = false; });
capture.addEventListener("input",()=>{
  if (!mine() || waiting) { settle(); return; }
  calm();
  const now = Array.from(capture.value);
  let same = 0;
  while (same < now.length && now[same] === written[same]) same += 1;
  for (let gone = written.length - same; gone > 0; gone -= 1) tap("Backspace",line);
  if (now.length > same) type(now.slice(same).join(""),line);
  written = now;
  // A line that was ended, or a long one between two words, is done with.
  if (!composing && (now.includes("\n") || (now.length > 200 && now.at(-1) === " "))) settle();
});
// The caret of the desktop is about to be somewhere else: what was written stays there and is not changed any more.
function settle() {
  // An input method that is still composing would go on with the old syllable at the new place.
  if (composing) { composing = false; capture.blur(); }
  written = [];
  capture.value = "";
}

// Keys that are down on the desktop. One whose release this page will not see is let go.
const down = new Set();
function release() {
  for (const key of down) send({type:"input_key",action:"up",key,modifiers:[]});
  down.clear();
}
capture.addEventListener("blur",()=>{ release(); written = []; capture.value = ""; });

// The name of the key to press on the desktop, or null when the character is the field's to take: a letter goes as its key only
// where that key gives this very letter, so an input method, Caps Lock and other layouts keep their meaning.
function keyOf(event) {
  const {code,key} = event;
  if (key === "Dead" || key === "Unidentified") return null;
  if (!known(code)) return NAMED.has(key) ? key : null;
  if (event.ctrlKey || event.metaKey || event.altKey || key.length > 1) return code;
  if (code === "Space") return key === " " ? code : null;
  if (code.startsWith("Key")) return key === (event.shiftKey ? code[3] : code[3].toLowerCase()) ? code : null;
  return code.startsWith("Digit") && key === code[5] ? code : null;
}
capture.addEventListener("keydown",event=>{
  if (!mine() || waiting) return;
  // Key code 229 is a key an input method took; what it makes of it comes as input.
  if (event.isComposing || composing || event.key === "Process" || event.keyCode === 229) return;
  // A paste is sent as the text itself by the paste handler; the chord must not also reach the desktop.
  if ((event.ctrlKey || event.metaKey) && event.code === "KeyV") return;
  const key = keyOf(event);
  if (key === null) return;
  // The field takes back what it has itself, a letter of a syllable at a time.
  if (key === "Backspace" && capture.value && !event.ctrlKey && !event.metaKey && !event.altKey) return;
  event.preventDefault();
  calm();
  if (!/^(Shift|Control|Alt|Meta)/.test(key)) settle();
  if (known(event.code)) {
    down.add(key);
    send({type:"input_key",action:"down",key,modifiers:[]});
  } else tap(key);
});
capture.addEventListener("keyup",event=>{
  if (!mine() || !down.has(event.code)) return;
  event.preventDefault();
  down.delete(event.code);
  send({type:"input_key",action:"up",key:event.code,modifiers:[]});
  // A Mac does not tell of a letter that is let go while Command is down.
  if (/^Meta/.test(event.code)) release();
});
function type(value,own) {
  const text = value.replace(/\r\n?/g,"\n").replace(/[\u0000-\u0009\u000b-\u001f\u007f-\u009f]/g,"");
  const lines = text.split("\n").map(partsOf), total = Array.from(text).length;
  const long = lines.length > 1 || lines[0].length > 1 ? longText(total) : undefined;
  lines.forEach((parts,index)=>{
    for (const part of parts) send({type:"input_text",text:part},own,long,Array.from(part).length);
    if (index < lines.length - 1) send({type:"input_key",action:"press",key:"Enter",modifiers:[]},own,long,1);
  });
}
document.addEventListener("paste",event=>{
  if (!mine() || waiting || event.target === input) return;
  event.preventDefault();
  // The Ctrl of the paste is still down on the desktop, where it would make something else of the text.
  release();
  settle();
  calm();
  type((event.clipboardData && event.clipboardData.getData("text")) || "",line);
});

// For a keyboard that does not work with the picture: what is written here is typed on the desktop when it is sent.
document.getElementById("input").addEventListener("submit",event=>{
  event.preventDefault();
  if (!mine() || waiting) return;
  calm();
  // One that was sent before and is still on its way stays valid: only what follows a lost one is not sent.
  type(input.value,line);
  input.value = "";
  input.focus();
});
for (const key of KEYS) {
  const element = document.getElementById("key-" + key);
  // Pressed while typing on the picture, it leaves the keyboard where it is.
  element.addEventListener("mousedown",event=>event.preventDefault());
  element.addEventListener("click",()=>{
    if (waiting) return;
    settle();
    tap(key);
  });
}

function entered() {
  if (mine()) {
    submit.disabled = false;
    // Until a picture of this controller has come there is nothing to aim at.
    enable(!waiting && Boolean(geometry));
    return;
  }
  submit.disabled = true;
  // Control has gone, or goes: what waited was meant for the desktop as it was.
  down.clear();
  finger = null;
  waiting = false;
  trouble = "";
  written = [];
  composing = false;
  capture.value = "";
  enable(false);
}
function rest() {}
function wake() {}

// Hands control back. True once the AI has it.
async function giveBack() {
  if (stopped || returning || !mine()) return false;
  if (composing) { complain("Finish entering text before returning control."); return false; }
  release();
  returning = true;
  submit.disabled = true;
  show("returning");
  status.textContent = "Sending your last input, then returning control…";
  // The last input has its answer before control goes.
  let pending = true;
  chain.then(() => { pending = false; },() => { lose("input"); pending = false; });
  if (!await drained(() => pending)) return false;
  let result;
  try { result = await post("return"); } catch { result = {status:"UNKNOWN"}; }
  returning = false;
  if (stopped) return false;
  if (result.status === "OK") {
    show("watching");
    status.textContent = watchingNow;
    return true;
  }
  await look().catch(() => {});
  if (!stopped) status.textContent = "Reach could not confirm that control was returned (" + result.status + "). The toolbar says who has it.";
  return false;
}

async function pull() {
  while (!stopped) {
    if (resting) { await pause(250); continue; }
    let wait = 150;
    try {
      const requestedLine = line;
      const response = await ask("frame" + (revision ? "?since=" + revision : ""));
      if (stopped) return;
      if (response.status === 200) {
        const bytes = await response.arrayBuffer();
        const seen = Number(response.headers.get("x-frame-revision"));
        const asked = response.headers.get("x-controller-epoch");
        // Control moved since the session was last asked: who has it is known before the picture is shown.
        if (Number(asked) > epoch) await look();
        await present({bytes,type:"image/png",width:null,height:null,over:() => asked !== String(epoch),shown:() => {
          // A picture already on its way when the answer was lost may predate the input.
          if (waiting && requestedLine === line && seen > revision) {
            waiting = false;
            // How much of a text is there is what the person needs to go on; their next input takes it away.
            if (unfinished) complain(unfinished); else calm();
          }
          revision = seen || revision;
          enable(mine() && !waiting);
          submit.disabled = !mine() || returning;
        }});
      } else if (response.status === 409) {
        const body = await response.json();
        if (body.status === "WAITING") say(waitingForImage);
        // What is wrong with the session is said by the session.
        else if (body.status !== "BUSY") await look();
        wait = body.status === "BUSY" ? 150 : 500;
      } else if (response.status !== 204) {
        await look();
        wait = 1000;
      } else {
        heard = Date.now();
        if (bar.dataset.link === "lost") show(control,"live");
      }
    } catch {
      if (stopped) return;
      show(control,"lost");
      say(reconnecting);
      wait = 1000;
    }
    await pause(wait);
  }
}
showAddress(document.getElementById("target").dataset.name);
void pull();
void follow();
