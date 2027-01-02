import {textParts} from "../browser/text_parts.mjs";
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
export const addressWarning="Check in the address bar of your browser that this page is at your DataRelay Reach address (REACH_HOST). The logo alone does not prove that this page is real.";
export const expiredCss=`:root{color-scheme:light dark;--page:#fcfcfc;--panel:#fff;--line:#e5e7eb;--text:#1f2937;--soft:#4b5563}
@media (prefers-color-scheme:dark){:root{--page:#1a1a1a;--panel:#262626;--line:#454545;--text:#f7f7f7;--soft:#d1d5db}.reach-mark{stroke:#2dd4bf}}
body{margin:0;min-height:100vh;display:grid;place-items:center;background:var(--page);color:var(--text);font:15px/1.6 Inter,system-ui,-apple-system,"Segoe UI",sans-serif}
main{box-sizing:border-box;width:min(100% - 32px,30rem);padding:28px;border:1px solid var(--line);border-radius:8px;background:var(--panel)}
svg{width:36px;height:auto;display:block}h1{margin:16px 0 8px;font-size:20px;line-height:1.35}p{margin:8px 0;color:var(--soft);overflow-wrap:anywhere}`;
export const expiredHtml=`<!doctype html><html><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>DataRelay Reach · Browser sign-in</title>
<link rel="icon" type="image/svg+xml" href="/native-login/member/assets/reach-favicon.svg">
<style>${expiredCss}</style>
<main>${symbol}<h1>This sign-in link has expired or cannot be used</h1>
<p>Start the sign-in again from Applications in Reach, or ask your AI client for a new link.</p><p>${addressWarning}</p></main></html>`;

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
  <span id="whose" hidden></span>
  <label id="views-choice" hidden><span>Showing</span> <select id="views" aria-label="Choose which of your open sessions to show"></select></label>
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
    <button id="retry" type="button" hidden>Try again</button>
    <button id="more" type="button" aria-controls="input" aria-expanded="false">More</button>
    <button id="return" type="button" aria-describedby="readiness" disabled>Return control</button>
    <button id="take" type="button">Take control</button>
    <button id="close" type="button" aria-label="Close viewer" hidden><span>Close viewer</span></button>
  </span>
</header>
<main id="work">
  <div id="stage" title="Click a field on the screen, then type, paste, or use Tab, Enter and Backspace. Only you see this screen; your assistant never does.">
    <img id="screen" alt="Stellar Cyber browser">
    <textarea id="capture" rows="1" aria-label="Keyboard input for the screen above" autocomplete="off" autocapitalize="off" autocorrect="off" spellcheck="false"></textarea>
  </div>
  <form id="input">
    <p id="hint">This is the Stellar Cyber sign-in page. Only you can see and control it; your assistant never sees this screen.</p>
    <label for="text">Type or paste here if it does not work on the page itself, for example from a password manager. It goes into the field you clicked.</label>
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
    <p id="address-warning" hidden></p>
    <button id="again" type="button" hidden>Open viewer</button>
    <a id="back" href="/native-login/member/portal" hidden></a>
    <a id="portal" href="/native-login/member/portal" hidden>Open Reach</a>
  </div>
</section>
<dialog id="leave" aria-labelledby="leave-title" aria-describedby="leave-text">
  <h2 id="leave-title">You still have control</h2>
  <p id="leave-text"></p>
  <div class="choices">
    <button id="leave-return" type="button">Return control and close</button>
    <button id="leave-pause" type="button">Close and keep the AI paused</button>
    <button id="leave-stay" type="button">Stay</button>
  </div>
</dialog>
<dialog id="missing" aria-labelledby="missing-title" aria-describedby="missing-text">
  <h2 id="missing-title">Your last input may not have arrived</h2>
  <p id="missing-text"></p>
  <p>If you return control now, the AI goes on with the page as it is.</p>
  <div class="choices">
    <button id="missing-look" type="button">Check and try again</button>
    <button id="missing-return" type="button">Return control anyway</button>
  </div>
</dialog>
<dialog id="ending" aria-labelledby="ending-title" aria-describedby="ending-text">
  <h2 id="ending-title">Cancel this sign-in?</h2>
  <p id="ending-text">The page closes and nothing you entered is saved. You can start the sign-in again later.</p>
  <div class="choices">
    <button id="ending-stay" type="button">Go on signing in</button>
    <button id="ending-cancel" type="button">Cancel sign-in</button>
  </div>
</dialog>
<script src="view.js"></script>
</html>`;

export const genericLoginHtml=loginHtml
  .replace(/<title>.*?<\/title>/,"<title>DataRelay Reach · Browser sign-in</title>")
  .replace("<h1>Stellar Cyber sign-in</h1>","<h1>DataRelay Reach · Browser sign-in</h1>")

  .replace('<span id="readiness" role="status">Waiting for Stellar Cyber to confirm sign-in.</span>','<span id="readiness" role="status"><span id="ready-text">Waiting for the approved page to load.</span> <span id="guidance">Sign in below yourself, then press Return control. Never type a password or code into an AI chat.</span></span>')
  .replaceAll("Stellar Cyber sign-in","Web application sign-in")
  .replace("This is the Web application sign-in page.","Check the sign-in tab\u2019s origin before entering credentials.")
  .replace("Stellar Cyber browser","Web application browser")
  .replace('id="target"','id="tab-origin"')
  .replace('aria-controls="target"','aria-controls="tab-origin"')
  .replace('<span id="state">','<label id="tab-choices" hidden><span>Tab</span> <select id="tabs" aria-label="Sign-in tab"></select></label><span id="state">');

// The page's own files. The shell is the same for a browser and for a desktop; what follows it brings the pictures and sends the input.
const part=name=>readFileSync(new URL("./viewer/"+name,import.meta.url),"utf8");
// The viewer of a session that goes on: it opens as whoever looks on sees it, until the session says who has control.
const live=html=>html.replace('data-control="offered"','data-control="watching"').replace('aria-label="Close viewer" hidden','aria-label="Close viewer"')
  .replace('<span id="control" role="status">AI is paused</span>','<span id="control" role="status">AI control</span>');
const watching=what=>'<span id="watching-text">You are watching. The AI goes on with its work, and nothing you do here reaches the '+what+'.</span>';
export const liveHtml=live(genericLoginHtml)
  .replace('<span id="ready-text">',watching("page")+'<span id="ready-text">')
  .replace("Connecting to the sign-in viewer\u2026","Connecting to the viewer\u2026")
  .replace("<title>DataRelay Reach \u00b7 Browser sign-in</title>","<title>DataRelay Reach \u00b7 Browser</title>")
  .replace("<h1>DataRelay Reach \u00b7 Browser sign-in</h1>","<h1>DataRelay Reach \u00b7 Browser</h1>")
  .replace("your assistant never sees this screen","your assistant does not see it while you have control")
  .replace("Only you see this screen; your assistant never does.","Your assistant does not see it while you have control.");
// REACH_PROOF, REACH_NAME and REACH_BASE are put in for each viewer by the Gateway.
export const desktopHtml=live(loginHtml)
  .replace('<title>','<meta name="viewer-proof" content="REACH_PROOF">\n<title>')
  .replace(/<title>.*?<\/title>/,"<title>DataRelay Reach \u00b7 Desktop</title>")
  .replace('href="favicon.svg"','href="/native-login/member/assets/reach-favicon.svg"')
  .replace('href="view.css"','href="REACH_BASE/view.css"').replace('src="view.js"','src="REACH_BASE/app.js"')
  .replace('<header id="bar"','<header id="bar" data-kind="desktop"')
  .replace("<h1>Stellar Cyber sign-in</h1>","<h1>DataRelay Reach \u00b7 Desktop</h1>")
  .replace('<span id="address-label">Remote page</span>','<span id="address-label">Desktop</span>')
  .replace('<span id="target" hidden></span>','<span id="target" data-name="REACH_NAME" hidden></span>')
  .replace("Waiting for Stellar Cyber to confirm sign-in.",watching("desktop")+'<span id="ready-text">Click the picture, then type. What you type goes straight to the desktop.</span>')
  .replace("Connecting to the sign-in viewer\u2026","Connecting to the desktop\u2026")
  .replace(/ title="Click a field[^"]*"/,"")
  .replace('alt="Stellar Cyber browser"','alt="Picture of the desktop" draggable="false"')
  .replace(/<p id="hint">[^<]*<\/p>/,'<p id="hint">If your keyboard does not work with the picture, write here and send it.</p>')
  .replace(/<label for="text">[^<]*<\/label>/,'<label for="text">Text to type on the desktop</label>')
  .replace('<input id="text" type="password" autocomplete="off" spellcheck="false">','<input id="text" autocomplete="off" autocapitalize="off" autocorrect="off" spellcheck="false" enterkeyhint="send">')
  .replace("<button>Send text</button>",'<button id="send">Send text</button>')
  .replace('<button id="cancel" type="button">Cancel sign-in</button>','<div id="keys"><button id="key-Enter" type="button">Enter</button><button id="key-Backspace" type="button">Backspace</button><button id="key-Tab" type="button">Tab</button><button id="key-Escape" type="button">Esc</button></div>');

export const loginCss="\n"+part("viewer.css");
const shell=part("shell.js"),adapters={browser:part("browser.js"),desktop:part("desktop.js")};
const scriptOf=(kind,values)=>("\n"+shell+"\n"+textParts.toString()+"\n"+adapters[kind]).replace(/__(CONTINUE|GENERIC|LIVE|DESKTOP|VIEWER_HEARTBEAT|ADDRESS_WARNING)__/g,(_,name)=>
  JSON.stringify({CONTINUE:null,GENERIC:false,LIVE:false,DESKTOP:kind==="desktop",VIEWER_HEARTBEAT:viewerHeartbeatMs,ADDRESS_WARNING:addressWarning,...values}[name]));
// `continueUrl` (a fixed same-origin path) sends this tab on to finish the OAuth connection after a hand-back.
// Without it the viewer keeps its original messages.
export const loginScriptFor=(continueUrl=null,generic=false)=>{
  if(continueUrl!==null&&!/^\/(?!\/)[A-Za-z0-9\/?=&._-]{1,64}$/u.test(continueUrl))throw Error("Invalid continuation path");
  return scriptOf("browser",{CONTINUE:continueUrl,GENERIC:generic});
};
export const loginScript=loginScriptFor(null);
// The viewer that outlives a hand-back, and the same for a desktop.
export const liveScript=scriptOf("browser",{GENERIC:true,LIVE:true});
export const desktopScript=scriptOf("desktop",{LIVE:true});
