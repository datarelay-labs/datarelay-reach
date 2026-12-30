// The bundled public_suffix_list.dat comes from publicsuffix.org (ICANN and
// PRIVATE sections). Refresh it from the upstream Public Suffix List.
import {readFileSync} from "node:fs";
import {isIP} from "node:net";
import {domainToASCII} from "node:url";

let rules;
function loadRules(){
 if(rules!==undefined)return rules;
 try{
  const source=readFileSync(new URL("./public_suffix_list.dat",import.meta.url),"utf8");
  const normal=new Set(),wildcard=new Set(),exception=new Set();
  for(const line of source.split(/\r?\n/u)){
   const rule=line.trim();
   if(!rule||rule.startsWith("//"))continue;
   if(rule.startsWith("!"))exception.add(domainToASCII(rule.slice(1)));
   else if(rule.startsWith("*."))wildcard.add(domainToASCII(rule.slice(2)));
   else normal.add(domainToASCII(rule));
  }
  rules={normal,wildcard,exception};
 }catch{rules=null;}
 return rules;
}

function registrableDomain(host,rules){
 if(host==="localhost"||isIP(host)||host.length>253)return null;
 const labels=host.split(".");
 if(!labels.every(label=>/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/u.test(label)))return null;
 let suffixLength=1; // The implicit "*" rule.
 for(let i=labels.length-1;i>=0;i--){
  const suffix=labels.slice(i).join("."),length=labels.length-i;
  if(rules.exception.has(suffix))return suffix;
  if(rules.normal.has(suffix))suffixLength=Math.max(suffixLength,length);
  if(i>0&&rules.wildcard.has(suffix))suffixLength=Math.max(suffixLength,length+1);
 }
 return labels.length>suffixLength?labels.slice(-suffixLength-1).join("."):null;
}

function parseUrl(value){
 if(typeof value!=="string"&&!(value instanceof URL))return null;
 try{
  const url=new URL(value);
  return url.origin==="null"||url.username||url.password?null:url;
 }catch{return null;}
}

function createMatcher(approvedOrigin,allowSiblings){
 const approved=parseUrl(approvedOrigin);
 const origin=approved?.origin??null;
 return Object.freeze({
  origin,
  get pslAvailable(){return allowSiblings&&loadRules()!==null;},
  contains(value){
   const url=parseUrl(value);
   if(!approved||!url)return false;
   if(url.origin===origin)return true;
   if(!allowSiblings||approved.protocol!=="https:"||url.protocol!=="https:"||url.port!==approved.port)
    return false;
   const list=loadRules();
   if(!list)return false;
   const domain=registrableDomain(approved.hostname,list);
   return domain!==null&&registrableDomain(url.hostname,list)===domain;
  }
 });
}

export const createExactOriginMatcher=origin=>createMatcher(origin,false);
export const createSiteMatcher=origin=>createMatcher(origin,true);

// URL syntax shared by the public tools and forward proxy. Network admission
// happens in the proxy, after canonicalization.
export function publicWebUrl(value){
 const raw=value instanceof URL?value.href:value;
 if(typeof raw!=="string"||!/^(?:https?):\/\/[^/]/iu.test(raw)||/[\\\s\x00-\x1f\x7f]/u.test(raw)||
    /^https?:\/\/[^/?#]*@/iu.test(raw))return null;
 const url=parseUrl(raw);
 if(!url||!["http:","https:"].includes(url.protocol)||url.port==="0")return null;
 const host=url.hostname.replace(/^\[|\]$/gu,"").replace(/\.$/u,"");
 if(!isIP(host)&&(host.length>253||!host.split(".").every(label=>/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/u.test(label))))return null;
 return url;
}

export const publicSiteMatcher=Object.freeze({origin:null,contains:value=>publicWebUrl(value)!==null});
