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

/** A page function that carries the helpers it calls: Playwright sends a function to the page as its text alone. */
export function withHelpers(fn,...helpers){
 // The text is this module's own source, never a caller's.
 const whole=(0,eval)("(function(...args){\n"+helpers.map(String).join("\n")+"\nreturn ("+fn+").apply(this,args);\n})");
 return Object.defineProperty(whole,"name",{value:fn.name});
}
