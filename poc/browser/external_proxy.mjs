import http from "node:http";
import {browserProxyArgs} from "./native_tunnel_proxy.mjs";
import {settings} from "./target_settings.mjs";

const QUESTION_DEADLINE_MS=2000;
const MAX_PENDING=64;
const text=(value,max)=>typeof value==="string"&&value.length>0&&value.length<=max&&!/[\u0000-\u001f\u007f:]/u.test(value);

/**
 * The browser's proxy when the Core owns it. The Core's Rust proxy listens on loopback and decides every destination,
 * pins every registered site and relays every byte; this module only describes it to the browser (the same flags, the
 * same Proxy challenge answer as the in-process proxy) and asks it the one question the browser needs answered: whether
 * a tunnel the browser could not open was refused by policy.
 *
 * The question is a request and a reply on a connection the worker opens itself, so its answer is ordered by the
 * caller, never by when an event happens to arrive. `settleDenials()` waits for every question still in flight.
 */
/**
 * The proxy description the Core puts in a worker's `open` arguments: exactly `{port,username,password}`.
 * `null` means none was given (the worker runs its own proxy); `false` means a description that must be refused.
 */
export function parseProxyArguments(value){
  if(value===undefined)return null;
  const keys=value&&typeof value==="object"&&!Array.isArray(value)?Object.keys(value).sort().join():"";
  if(keys!=="password,port,username"||!validProxy(value))return false;
  return Object.freeze({port:value.port,username:value.username,password:value.password});
}
const validProxy=({port,username,password})=>Number.isInteger(port)&&port>=1&&port<=65535&&text(username,64)&&text(password,256);

export function openExternalProxy({port,username,password,origin,pin,nativeCertificateException=true,publicContext=false}){
  if(!validProxy({port,username,password}))throw Error("Invalid proxy");
  const target=publicContext?null:settings(origin,pin);
  const server="http://127.0.0.1:"+port;
  const authorization="Basic "+Buffer.from(username+":"+password).toString("base64");
  const pending=new Set();
  let closed=false;

  function ask(authority){
    return new Promise(resolve=>{
      let settled=false;
      const finish=value=>{
        if(settled)return;
        settled=true;
        pending.delete(request);
        resolve(value);
      };
      const request=http.request({host:"127.0.0.1",port,method:"GET",path:"/isoc/denied/"+authority,agent:false,
        timeout:QUESTION_DEADLINE_MS,headers:{host:"proxy","proxy-authorization":authorization,connection:"close"}},reply=>{
        reply.resume();
        finish(reply.statusCode===200&&reply.headers["x-isoc-denied"]==="1");
      });
      // A question that cannot be answered is "not denied": the navigation then reports the browser's own failure and
      // never a policy verdict the proxy did not give.
      request.on("timeout",()=>{request.destroy();finish(false);});
      request.on("error",()=>finish(false));
      request.on("close",()=>finish(false));
      pending.add(request);
      request.end();
    });
  }

  const inflight=new Set();
  return Object.freeze({
    proxy:Object.freeze({server,username,password}),
    args:browserProxyArgs(target,nativeCertificateException),
    ...(publicContext?{
      challengeCredentials(challenge){
        if(challenge.source==="Proxy"&&challenge.realm==="ISOC"&&typeof challenge.origin==="string"){
          const address=challenge.origin.startsWith("http://")?challenge.origin:"http://"+challenge.origin;
          const challenger=URL.canParse(address)?new URL(address):null;
          if(challenger?.origin===server&&!challenger.username&&!challenger.password)
            return {response:"ProvideCredentials",username,password};
        }
        return {response:"CancelAuth"};
      },
      destinationDenied(url){
        if(closed||inflight.size>=MAX_PENDING)return Promise.resolve(false);
        const port=url.port||(url.protocol==="http:"?80:443);
        const host=url.hostname.replace(/^\[|\]$/gu,"").replace(/\.$/u,"");
        const answer=ask(host+":"+port).finally(()=>inflight.delete(answer));
        inflight.add(answer);
        return answer;
      },
      async settleDenials(){
        while(inflight.size)await Promise.allSettled([...inflight]);
      }
    }:{}),
    close(){
      closed=true;
      for(const request of [...pending])request.destroy();
      return Promise.resolve();
    }
  });
}
