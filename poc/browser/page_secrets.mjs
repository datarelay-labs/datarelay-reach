// Which form fields hold something a person keeps to themselves, beyond the password fields of a sign-in form.
//
// `credentialSelector` decides what is a sign-in form: a page with one is handled as a login page, so it names only what every
// such form has. Much of what must not leave the page looks like an ordinary text box: a one-time code without its autocomplete
// word, an API key on a settings page, a card number, a password its "show" button turned into text. Their value is withheld by
// this rule and the answer says so; the field itself stays usable, because a person may well ask to fill it.
//
// The functions are written into the page with whatever reads a field there; they must not close over module scope.

export function isSecretField(element){
 if(!element.matches("input,textarea,[contenteditable]:not([contenteditable=false]),[role=textbox],[role=searchbox],[role=spinbutton]"))return false;
 if(element.matches("input[type=password],[data-secret],[autocomplete*=password],[autocomplete~=one-time-code],[autocomplete*=cc-number],[autocomplete*=cc-csc],[autocomplete*=cc-exp]"))return true;
 if(element.closest?.("[data-secret]"))return true;
 if(element.matches("input[type=checkbox],input[type=radio],input[type=button],input[type=submit],input[type=reset],input[type=range],input[type=color],input[type=file]"))return false;
 // It was a password field when it was last looked at: showing the text does not make it public.
 if(globalThis[Symbol.for("reach.secret-fields")]?.has(element))return true;
 const masked=getComputedStyle(element).webkitTextSecurity;
 if(masked&&masked!=="none")return true;
 const value=typeof element.value==="string"?element.value:element.textContent??"";
 // What it holds says so by its own form: a signed token, a private key, a key with a vendor's prefix.
 if(/^\s*(?:eyJ[\w-]{8,}\.[\w-]{8,}\.|-----BEGIN [A-Z ]*PRIVATE KEY|(?:sk|rk|pk)[-_](?:live|test|ant|proj)[-_]|gh[pousr]_\w{20}|github_pat_|xox[abeoprs]-|AKIA[0-9A-Z]{16}\b|AIza[\w-]{30})/u.test(value))return true;
 const digits=value.replace(/[ -]/gu,"");
 if(/^\d{13,19}$/u.test(digits)){
  // A payment card number carries a check digit; another long number passes for one in ten by chance.
  let sum=0;
  for(let i=0;i<digits.length;i++){let digit=Number(digits[digits.length-1-i]);if(i%2){digit*=2;if(digit>9)digit-=9;}sum+=digit;}
  if(sum%10===0&&/^(?:3[4-7]|4|5[1-5]|2[2-7]|6)/u.test(digits))return true;
 }
 // One box per digit is how a one-time code is asked for.
 if(element.maxLength===1&&(element.inputMode==="numeric"||element.type==="tel"||element.type==="number"))return true;
 const root=element.getRootNode();
 const named=[element.getAttribute("autocomplete"),element.getAttribute("name"),element.id,element.getAttribute("aria-label"),element.getAttribute("placeholder"),
  element.getAttribute("title"),...Array.from(element.labels??[]).slice(0,4).map(label=>label.textContent),
  ...(element.getAttribute("aria-labelledby")??"").split(/\s+/u).filter(Boolean).slice(0,4).map(id=>root.getElementById?.(id)?.textContent)];
 return named.some(text=>{
  if(!text)return false;
  const words=text.slice(0,200).replace(/([a-z0-9])([A-Z])/gu,"$1 $2").replace(/[_\-./:[\]()*]+/gu," ").replace(/\s+/gu," ").toLowerCase();
  return /\b(?:otp|totp|2fa code|mfa code|passcode|pass code|password|passwd|pwd|passphrase|pin|one time (?:code|pin)|(?:verification|security|authentication|auth|access|recovery|backup|sms|login) code|secret|client secret|(?:api|access|private|secret|signing|encryption|license|shared|pre shared) ?key|psk|apikey|(?:access|api|auth|bearer|refresh|session|personal access|security|secret) token|token|cvv2?|cvc2?|csc|card ?(?:number|no)|credit card|ssn|social security(?: number)?)\b/u.test(words)||
   /비밀\s?번호|패스워드|인증\s?(?:번호|코드|키)|보안\s?(?:코드|키)|카드\s?번호|일회용|토큰|비밀\s?키|시크릿|(?:api|액세스|접근|라이선스)\s?키|주민\s?(?:등록)?\s?번호/iu.test(words);
 });
}

// Elements whose shown text can be a value somebody typed. Form controls are not read as text at all.
export const secretTextSelector="[data-secret],[contenteditable]:not([contenteditable=false]),[role=textbox],[role=searchbox],[role=spinbutton]";

// Whether an element, or one it lies in, holds such a value (isSecretField) or is marked as one. `known` remembers answers.
export function insideSecret(element,selector,known){
 for(let node=element.closest(selector);node;node=node.parentElement?.closest(selector)){
  if(!known.has(node))known.set(node,node.matches("[data-secret]")||isSecretField(node));
  if(known.get(node))return true;
 }
 return false;
}

// What a page keeps secret is taken out of everything that is told about it in one way, whatever could repeat it: a cell, a link, the name of
// a button, a tooltip, a description. protectedWords reads the values (the one place that does), secretsBeside says which of them go with an
// element, and masked and repeats compare. All of them are asked before a text is cut: a part of a value is a part of a secret.

/** The values that are kept secret in a part of the page, its open shadow trees included. The value of a sign-in field is never read, not even
 *  for this. */
export function protectedWords(place){
 const fields="[data-secret],input,textarea,[contenteditable]:not([contenteditable=false]),[role=textbox],[role=searchbox],[role=spinbutton]",found=new Set();
 const hosts=root=>root?.querySelectorAll?[...root.querySelectorAll("*")].filter(node=>node.shadowRoot).map(node=>node.shadowRoot):[];
 for(let roots=place?.shadowRoot?[place,place.shadowRoot]:[place],i=0;i<roots.length&&i<200;i++){
  const root=roots[i];
  for(const node of [...root?.matches?.("[data-secret]")?[root]:[],...root?.querySelectorAll?.(fields)??[]]){
   if(node.matches('input[type="password"],input[autocomplete*="password"],input[autocomplete="one-time-code"]')||!node.closest("[data-secret]")&&!isSecretField(node))continue;
   const text=(typeof node.value==="string"&&node.value||node.textContent||"").replace(/\s+/gu," ").trim();
   if(text)found.add(text);
  }
  roots.push(...hosts(root));
 }
 return [...found].sort((a,b)=>b.length-a.length);
}

/** A text that the page shows, without these words in it. A short word is only meant where it stands by itself: "731" is not in "17310". One
 *  letter or two are in too much else. */
export function masked(text,words){
 for(const word of words){
  if(word.length<3)continue;
  if(word.length<6){
   const exact=word.replace(/[.*+?^${}()|[\]\\]/gu,"\\$&");
   text=text.replace(new RegExp("(?<![\\p{L}\\p{N}])"+exact+"(?![\\p{L}\\p{N}])","gu"),"[withheld]");
   continue;
  }
  text=text.replaceAll(word,"[withheld]");
  // A long one that was cut off somewhere.
  for(let at;word.length>16&&(at=text.indexOf(word.slice(0,16)))>=0;)text=text.slice(0,at)+"[withheld]"+text.slice(at).replace(/^\S+/u,"");
 }
 return text;
}

/** Whether a text tells one of these words. */
export function repeats(text,words){
 const whole=(text??"").replace(/\s+/gu," ");
 return masked(whole,words)!==whole||words.some(word=>whole.trim()===word);
}

/** What is kept secret beside an element, for a reader of many: `known` remembers, and nothing is looked for where nothing in this part of the
 *  document is secret. */
export function secretsBeside(element,known){
 const root=element.getRootNode(),of=place=>{if(!known.has(place))known.set(place,protectedWords(place));return known.get(place);};
 if(!of(root).length)return [];
 return of(element.closest("tr,[role=row],.ag-row")??element.parentElement?.closest("li")??element.closest("li")??element.parentElement??element);
}

// What the secret fields of a document hold, and where the elements lie that take their name from what is in them. The name of a
// table cell or a button is the text in it, a field's value included.
// The value of a sign-in field (`credentials`) is never read, not even for this; names around one are withheld as a whole.
export function secretsInNames([selector,credentials]){
 const found=[],roots=[document],known=new WeakMap();
 const rect=element=>{const {x,y,width,height}=element.getBoundingClientRect();return {x:Math.round(x),y:Math.round(y),width:Math.round(width),height:Math.round(height)};};
 for(let i=0,seen=0;i<roots.length&&found.length<200;i++)for(const node of roots[i].querySelectorAll("*")){
  if(node.shadowRoot)roots.push(node.shadowRoot);
  if(!node.matches(selector+",input,textarea")||node.matches(credentials)||++seen>2000||!(node.closest("[data-secret]")||isSecretField(node)))continue;
  const text=(typeof node.value==="string"&&node.value||node.textContent||"").replace(/\s+/gu," ").trim();
  if(!text)continue;
  const boxes=[];
  for(let at=node,level=0;at&&level<12;at=at.parentElement??at.getRootNode().host,level++)boxes.push(rect(at));
  // A label of something else in the same row, or beside it, can repeat the value.
  const near=node.closest("tr,[role=row],.ag-row")??node.parentElement?.closest("li")??node.parentElement;
  found.push({text,boxes,...(near?{near:rect(near)}:{})});
  if(found.length>=200)break;
 }
 return found;
}

// The text of an element as a person sees it: without what is hidden, skipped or secret.
export function shownText(element,skip,selector,known,limit){
 const walker=document.createTreeWalker(element,NodeFilter.SHOW_TEXT);
 let text="";
 for(let node=walker.nextNode(),seen=0;node&&text.length<limit*4&&seen<5000;node=walker.nextNode(),seen++){
  const parent=node.parentElement;
  if(!node.nodeValue.trim()){text+=" ";continue;}
  if(!parent.closest(skip)&&parent.checkVisibility({visibilityProperty:true})&&!insideSecret(parent,selector,known))text+=node.nodeValue;
 }
 return text.replace(/\s+/gu," ").trim().slice(0,limit);
}

// The address of a link without what signs its holder in. The rest of the address is needed to follow it and stays.
export function withoutSecrets(address){
 const strong=/^(?:.*[_\-.])?(?:token|secret|password|passwd|pwd|passcode|otp|jwt|sig|signature|assertion|samlresponse|samlart|credential|apikey|sessionid|jsessionid|phpsessid|ticket)$/iu;
 const strongPairs=/^(?:access|api|auth|private|x-amz)[_\-.]?(?:key|token|credential|security-token)$/iu;
 const weak=/^(?:code|key|sid|auth|session|state|nonce|invite|invitation)$/iu;
 const random=value=>value.length>=16&&/\d/u.test(value)&&/[a-z]/iu.test(value);
 const secret=(name,value)=>value!==""&&(strong.test(name)||strongPairs.test(name)||weak.test(name)&&random(value)||/^eyJ[\w-]{8,}\.[\w-]{8,}\./u.test(value));
 let changed=false;
 const clean=params=>{for(const [name,value] of [...params])if(secret(name,value)){params.set(name,"REDACTED");changed=true;}return params;};
 const url=new URL(address);
 if(url.username||url.password){url.username="";url.password="";}
 clean(url.searchParams);
 const hash=url.hash.slice(1),query=hash.indexOf("?");
 const own=query>=0?hash.slice(query+1):/^[^/!?=&]+=/u.test(hash)?hash:"";
 if(own){
  const before=changed;
  changed=false;
  const params=clean(new URLSearchParams(own));
  if(changed)url.hash=(query>=0?hash.slice(0,query+1):"")+params;
  changed||=before;
 }
 return {href:url.href,redacted:changed};
}

// Which page a picture shows, as it is kept with the picture: the address and the title, without what signs somebody in. The path, the
// query and the numbers of the page stay, because they say which page it was.
export function pageFacts(address,title){
 let href=address,redacted=false;
 if(address!==null){
  const safe=withoutSecrets(address),url=new URL(safe.href);
  redacted=safe.redacted||/^[a-z]+:\/\/[^/?#]*@/iu.test(address);
  // A link that lets its holder in carries the secret in its path.
  let after=false;
  url.pathname=url.pathname.split("/").map(part=>{
   const hide=/^eyJ[\w-]{8,}\.[\w-]{8,}\./u.test(part)||after&&part.length>=6&&!/^[a-z]+(?:[-_][a-z]+)*$/u.test(part);
   if(part)after=/^(?:invites?|invitations?|join|verify|verification|confirm|activate|activation|reset|reset[-_]password|password[-_]reset|magic(?:[-_]?link)?|one[-_]time|otp|tokens?|t)$/iu.test(part);
   if(hide)redacted=true;
   return hide?"REDACTED":part;
  }).join("/");
  href=url.href;
 }
 let words=title;
 if(words!==null){
  // A page without a title is shown under its address.
  if(/^\s*(?:[a-z][\w+.-]*:)?\/\//iu.test(words))words=null;
  else words=words.replace(/((?:password|passwd|passcode|secret|token|credential|api[ _-]?key|비밀번호|토큰)\s*[:=]\s*)\S+/giu,"$1…")
   .replace(/((?:\b(?:code|otp|pin)\b|인증\s?(?:번호|코드))[^\d]{0,12})\d{4,8}\b/giu,"$1…")
   .replace(/((?<![a-z0-9])(?:(?:code|otp|pin|passcode)\s+is|bearer)\s+)\S+/giu,"$1…")
   .replace(/((?<![a-z0-9])(?:pin|pwd|passcode|otp)(?![a-z0-9])[\s:=_-]*(?:is\s+)?)(?=[^\s\d]*\d)\S{4,}/giu,"$1…")
   .replace(/\beyJ[\w-]{8,}\.[\w-]{8,}\.[\w-]*/gu,"…")
   .replace(/[\w-]{24,}/gu,value=>/\d/u.test(value)&&/[a-z]/iu.test(value)?"…":value).trim()||null;
  // A title that tells a person a code in a wording that nothing above knows is left out: it is never known where the code begins.
  if(words===title&&/(?<![a-z0-9])(?:your|device|use|enter|access|backup|recovery|security|verification|log[ -]?in|sign[ -]?in|one[ -]time)\s+(?:code|pin|passcode)(?![a-z0-9])/iu.test(words))words=null;
 }
 return {href,redacted,title:words};
}

/** A page function that carries the helpers it calls: Playwright sends a function to the page as its text alone. */
export function withHelpers(fn,...helpers){
 // The text is this module's own source, never a caller's.
 const whole=(0,eval)("(function(...args){\n"+helpers.map(String).join("\n")+"\nreturn ("+fn+").apply(this,args);\n})");
 return Object.defineProperty(whole,"name",{value:fn.name});
}
