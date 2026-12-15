import express from "express";
import {createHash,randomBytes,timingSafeEqual} from "node:crypto";
import {encodeSecret,wipe} from "../rdp/rdp_worker_protocol.mjs";
import {desktopResults} from "./desktop_manager.mjs";

export const desktopLoginPath = "/native-login/desktop";
export const desktopToken = value => typeof value === "string" && /^[A-Za-z0-9_-]{43}$/u.test(value);
export const isDesktopLoginPath = value => typeof value === "string" &&
  value.startsWith(desktopLoginPath+"/") && desktopToken(value.slice(desktopLoginPath.length+1));

// The Fetch standard serializes Origin as null for a native form under no-referrer.
export const isReferrerlessDesktopPost = (method,path,headers) => method === "POST" &&
  isDesktopLoginPath(path) && headers.origin === "null" && headers["sec-fetch-site"] === "same-origin";
const ttl = 600_000;
const digest = value => createHash("sha256").update(value).digest();
const random = () => randomBytes(32).toString("base64url");

export function createDesktopLogin({origin,targets,manager,clock=Date.now,diagnose}) {
  const tokens = new Map();
  function sweep() {
    for (const [key,entry] of tokens) if (entry.expires <= clock()) tokens.delete(key);
  }
  function clear(member,target) {
    for (const [key,entry] of tokens)
      if (entry.member === member && (!target || entry.target === target)) tokens.delete(key);
  }
  return Object.freeze({
    async issue(member,target) {
      const result = await manager.beginLogin(member,target);
      if (result.status !== "AUTH_REQUIRED") return result;
      if (manager.state(member,target).state !== "auth_required") return {status:"CANCELLED"};
      sweep();
      clear(member,target);
      const token = random();
      tokens.set(digest(token).toString("hex"),{member,target,expires:clock()+ttl});
      return {status:"AUTH_REQUIRED",login_url:origin+desktopLoginPath+"/"+token,expires_in_s:ttl/1000};
    },
    clear,
    revokeMember(member) {
      clear(member);
      return manager.closeMember(member);
    },
    close: () => tokens.clear(),
    router: (session,escape) => createRouter({origin,targets,manager,session,escape,diagnose,clock,
      lookup(member,token) {
        sweep();
        if (!desktopToken(token)) return null;
        const key = digest(token).toString("hex"), entry = tokens.get(key);
        return entry?.member === member ? {entry,consume:() => tokens.delete(key)} : null;
      }})
  });
}

function page(res,body,status=200) {
  return res.status(status).type("html").send('<!doctype html><html lang="en"><meta charset="utf-8">'+
    '<title>DataRelay Reach</title>'+body);
}
const invalid = res => page(res,"<h1>Desktop sign-in unavailable</h1><p>This sign-in link is not valid. It may already have been used, it may have expired, or it may belong to another account.</p><p>Ask your AI to request a new desktop sign-in.</p>",400);
const hidden = (name,value) => '<input type="hidden" name="'+name+'" value="'+value+'">';
const notify = (diagnose,event) => { try { diagnose?.(event); } catch {} };

async function readForm(req) {
  const limit = 4096;
  const bytes = Buffer.alloc(limit);
  let length = 0;
  try {
    for await (const chunk of req.iterator({destroyOnReturn:false})) {
      if (length + chunk.length > limit) {
        wipe(chunk);
        return null;
      }
      chunk.copy(bytes,length);
      length += chunk.length;
      wipe(chunk);
    }
    const fields = new Map();
    const raw = new TextDecoder("utf-8",{fatal:true}).decode(bytes.subarray(0,length));
    for (const part of raw.split("&")) {
      const equal = part.indexOf("=");
      if (equal < 1) return null;
      const name = part.slice(0,equal);
      if (!["csrf","username","password","domain"].includes(name) || fields.has(name)) return null;
      fields.set(name,decodeURIComponent(part.slice(equal+1).replaceAll("+"," ")));
    }
    const csrf = fields.get("csrf");
    if (!desktopToken(csrf)) return null;
    const credentials = {username:fields.get("username"),password:fields.get("password"),domain:fields.get("domain")??""};
    // Match the secret protocol before consuming the token or starting a replacement worker.
    wipe(encodeSecret(credentials));
    return {csrf,credentials};
  } catch {
    return null;
  } finally {
    wipe(bytes);
    if (!req.readableEnded) req.resume();
  }
}

function createRouter({origin,targets,manager,session,escape,lookup,diagnose,clock}) {
  const router = express.Router();
  router.use((_req,res,next) => {
    res.set({"Cache-Control":"no-store","Referrer-Policy":"no-referrer","X-Frame-Options":"DENY",
      "X-Content-Type-Options":"nosniff",
      "Content-Security-Policy":"default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"});
    next();
  });
  router.get("/:token",(req,res) => {
    const token = req.params.token;
    const owner = session(req);
    if (!desktopToken(token)) return invalid(res);
    const path = desktopLoginPath+"/"+token;
    if (!owner) {
      // Match site-add's same-site hop for the Strict member cookie.
      if (req.query.b !== "1") return page(res,'<meta http-equiv="refresh" content="0;url='+path+'?b=1">'+
        '<h1>Opening the sign-in</h1><p><a href="'+path+'?b=1">Continue</a></p>');
      // The member invitation form uses the existing Origin check. Send only
      // the service origin as its referrer and keep the ticket path private.
      return page(res,'<meta name="referrer" content="strict-origin"><h1>Sign in to continue</h1><form method="post" action="/native-login/member/session">'+
        hidden("next",path)+'<label>Member <input name="member" autocomplete="username" required></label> '+
        '<label>Invitation code <input name="code" type="password" autocomplete="off" required></label> <button>Sign in</button></form>');
    }
    const ticket = lookup(owner.member,token);
    if (!ticket) return invalid(res);
    const {entry} = ticket;
    const csrf = random();
    entry.csrf = digest(csrf);
    entry.sessionKey = owner.key;
    notify(diagnose,{kind:"desktop_login_page"});
    return page(res,"<h1>"+escape(entry.target.alias)+"</h1><p>Certificate fingerprint prefix "+
      targets.fingerprintPrefix(owner.member,entry.target)+'</p><form method="post" action="'+path+'" autocomplete="off">'+
      hidden("csrf",csrf)+'<label>Remote username <input name="username" autocomplete="off" required></label> '+
      '<label>Remote password <input name="password" type="password" autocomplete="new-password" required></label> '+
      '<label>Domain (optional) <input name="domain" autocomplete="off"></label> <button>Sign in</button></form>');
  });
  router.post("/:token",async (req,res) => {
    const start = clock();
    const postedOrigin = req.get("origin"), fetchSite = req.get("sec-fetch-site");
    if ((fetchSite !== undefined && fetchSite !== "same-origin") ||
        (postedOrigin !== origin && !isReferrerlessDesktopPost(req.method,req.originalUrl,req.headers))) return invalid(res);
    if (!req.is("application/x-www-form-urlencoded") ||
        ![undefined,"identity"].includes(req.get("content-encoding"))) return invalid(res);
    const owner = session(req);
    if (!owner) return invalid(res);
    const form = await readForm(req);
    const ticket = lookup(owner.member,req.params.token);
    if (!form || !ticket || ticket.entry.sessionKey !== owner.key ||
        session(req)?.key !== owner.key || !timingSafeEqual(ticket.entry.csrf,digest(form.csrf))) return invalid(res);
    ticket.consume();
    const {target} = ticket.entry;
    let result;
    try {
      result = await manager.beginLogin(owner.member,target);
      if (result.status === "AUTH_REQUIRED") {
        if (session(req)?.key !== owner.key) return invalid(res);
        const submitted = manager.submitCredentials(owner.member,target,form.credentials);
        form.credentials = undefined;
        result = await submitted;
      }
    } finally {
      form.credentials = undefined;
    }
    const code = desktopResults.includes(result?.status) ? result.status : "CONNECT_FAILED";
    notify(diagnose,{kind:"desktop_login_result",code,ms:Math.max(0,clock()-start)});
    const seconds = code === "RETRY_LATER" && Number.isSafeInteger(result.retry_in_s) ? " "+result.retry_in_s : "";
    return page(res,"<h1>"+code+seconds+"</h1>");
  });
  router.use((_req,res) => invalid(res));
  router.use((_error,_req,res,_next) => invalid(res));
  return router;
}
