const minute = 60_000;
const limits = Object.freeze({targetCount:2,targetWindow:15*minute,memberCount:6,memberWindow:60*minute,cooldown:5*minute});

export const desktopStates = Object.freeze(["none","connecting","auth_required","authenticating","active","disconnected"]);
export const desktopResults = Object.freeze([
  "AUTH_REQUIRED","ACTIVE","AUTH_FAILED","ACCOUNT_RESTRICTED","CERTIFICATE_MISMATCH",
  "CONNECT_FAILED","CONNECT_TIMEOUT","PROTOCOL_REJECTED","SESSION_LIMIT","DISCONNECTED_BY_SERVER",
  "CANCELLED","ADDRESS_REQUIRED","BAD_FRAME","BAD_CONTROL","NOT_READY","BAD_SECRET","NOT_AUTHENTICATING","NOT_IMPLEMENTED",
  "SESSION_BUSY","RETRY_LATER","CLEANUP_FAILED"
]);
export const desktopReasons = Object.freeze([...desktopResults,"STARTED","SUBMITTED","CLOSED","SHUTDOWN",
  "WORKER_EXITED","IDLE_EXPIRED","LIFETIME_EXPIRED","SOCKET_ERROR"]);
const fixed = code => desktopResults.includes(code) ? code : "CONNECT_FAILED";
const emit = (diagnose, event) => { try { diagnose?.(event); } catch {} };
const keyFor = (member, target) => JSON.stringify([member,target.target_id]);

export function createDesktopManager({targets, supervisor, clock=Date.now, diagnose}) {
  const sessions = new Map(), targetAttempts = new Map(), memberAttempts = new Map();
  let shutdown;

  function transition(entry, state, reason, last_result=entry.last_result) {
    Object.assign(entry,{state,last_result});
    if (state === "disconnected") entry.session = undefined;
    emit(diagnose,{kind:"desktop_state",state,reason});
  }

  function retry(member, target) {
    const now = clock();
    const key = keyFor(member,target);
    const own = targetAttempts.get(key);
    if (own) own.attempts = own.attempts.filter(at => at + limits.targetWindow > now);
    const recent = (memberAttempts.get(member) ?? []).filter(at => at + limits.memberWindow > now);
    memberAttempts.set(member,recent);
    const targetUntil = own?.attempts.length >= limits.targetCount ? own.attempts[0]+limits.targetWindow : 0;
    const memberUntil = recent.length >= limits.memberCount ? recent[0]+limits.memberWindow : 0;
    const until = Math.max(targetUntil,memberUntil,own?.until ?? 0);
    if (until > now) return {status:"RETRY_LATER",retry_in_s:Math.ceil((until-now)/1000)};
  }

  function retire(entry) {
    return entry.retiring ??= (async () => {
      try {
        await supervisor.stop(entry.member,entry.target.target_id);
        return "OK";
      } catch {
        transition(entry,"disconnected","CLEANUP_FAILED","CLEANUP_FAILED");
        return "CLEANUP_FAILED";
      }
    })();
  }

  async function beginLogin(member, target) {
    if (shutdown || !targets.forMember(member).includes(target)) return {status:"CONNECT_FAILED"};
    const key = keyFor(member,target), previous = sessions.get(key);
    if (previous?.state === "active") return {status:"ACTIVE"};
    if (previous && !["auth_required","disconnected"].includes(previous.state)) return {status:"SESSION_BUSY"};
    const wait = retry(member,target);
    if (wait) return wait;
    if (previous?.state === "auth_required") return {status:"AUTH_REQUIRED"};

    const entry = {member,target,last_result:previous?.last_result ?? null};
    sessions.set(key,entry);
    transition(entry,"connecting","STARTED");
    try {
      if (previous?.retiring && await previous.retiring !== "OK") {
        transition(entry,"disconnected","CLEANUP_FAILED","CLEANUP_FAILED");
        return {status:"CLEANUP_FAILED"};
      }
      if (entry.cancelled || shutdown) return {status:"CANCELLED"};
      const delayed=retry(member,target);
      if (delayed) {
        transition(entry,"disconnected",delayed.status);
        return delayed;
      }
      const {session,handle,connection} = await targets.open(supervisor,member,target,{onEvent(event) {
        if (event.type === "session_ended" && entry.state === "active" && !entry.cancelled) {
          transition(entry,"disconnected",event.code,event.code);
          void retire(entry);
        }
      }});
      void handle.closing.then(reason => {
        entry.retiring ??= handle.closed.then(code => {
          if (code !== "CLEANUP_FAILED") return "OK";
          transition(entry,"disconnected",code,code);
          return code;
        });
        if (entry.state !== "disconnected" && !entry.cancelled) {
          const reported = desktopReasons.includes(reason) ? reason : "WORKER_EXITED";
          transition(entry,"disconnected",reported);
        }
      });
      const status = fixed(await connection);
      if (entry.cancelled || shutdown) return {status:"CANCELLED"};
      if (status === "AUTH_REQUIRED" && entry.state === "connecting") {
        entry.session = session;
        transition(entry,"auth_required",status,status);
        return {status};
      }
      const result = status === "AUTH_REQUIRED" ? "CONNECT_FAILED" : status;
      transition(entry,"disconnected",result,result);
      await retire(entry);
      return {status:result};
    } catch (error) {
      if (entry.cancelled || shutdown) return {status:"CANCELLED"};
      const status = ["CAPACITY","MEMBER_CAPACITY"].includes(error?.code) ? "SESSION_LIMIT" :
        error?.code === "HELLO_TIMEOUT" ? "CONNECT_TIMEOUT" : "CONNECT_FAILED";
      transition(entry,"disconnected",status,status);
      await retire(entry);
      return {status};
    }
  }

  async function submitCredentials(member,target,credentials) {
    const key = keyFor(member,target), entry = sessions.get(key);
    if (shutdown || !targets.forMember(member).includes(target)) return {status:"NOT_AUTHENTICATING"};
    const wait = retry(member,target);
    if (wait) return wait;
    if (entry?.state !== "auth_required") return {status:"NOT_AUTHENTICATING"};
    const now = clock();
    const own = targetAttempts.get(key) ?? {attempts:[],until:0};
    targetAttempts.set(key,own);
    own.attempts.push(now);
    memberAttempts.get(member).push(now);
    transition(entry,"authenticating","SUBMITTED");

    let status;
    try {
      const pending = entry.session.submitCredentials(credentials);
      credentials = undefined;
      status = fixed(await pending);
    } catch {
      status = "CONNECT_FAILED";
    }
    if (["AUTH_FAILED","ACCOUNT_RESTRICTED"].includes(status)) own.until = clock()+limits.cooldown;
    if (entry.cancelled || shutdown) return {status:"CANCELLED"};
    if (status === "ACTIVE" && entry.state === "authenticating") {
      transition(entry,"active",status,status);
    } else {
      if (status === "ACTIVE") status = "CONNECT_FAILED";
      transition(entry,"disconnected",status,status);
      await retire(entry);
    }
    return {status};
  }

  async function close(member,target) {
    if (!targets.forMember(member).includes(target)) return {status:"CONNECT_FAILED"};
    const entry = sessions.get(keyFor(member,target));
    if (!entry) return {status:"OK"};
    entry.cancelled = true;
    transition(entry,"disconnected","CLOSED");
    return {status:await retire(entry)};
  }

  return Object.freeze({
    state(member,target) {
      const entry = sessions.get(keyFor(member,target));
      return {state:entry?.state ?? "none",last_result:entry?.last_result ?? null};
    },
    beginLogin,submitCredentials,close,
    async closeMember(member) {
      const results = await Promise.all(targets.forMember(member).map(target => close(member,target)));
      if (results.some(result => result.status === "CLEANUP_FAILED")) throw new Error("CLEANUP_FAILED");
    },
    closeAll() {
      if (!shutdown) {
        shutdown = supervisor.shutdown();
        for (const entry of sessions.values()) {
          entry.cancelled = true;
          transition(entry,"disconnected","SHUTDOWN");
        }
      }
      return shutdown;
    }
  });
}
