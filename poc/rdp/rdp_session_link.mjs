import {createRdpSession} from "./rdp_session.mjs";

/**
 * Connects one supervised worker to one session. Credentials use the separate secret channel. Inputs go out through
 * the worker's closed control vocabulary, results and
 * frame sizes come back into the gate, raw pixels go to `onFrame`, and the worker's closure closes the session.
 */
export async function openRdpSession({supervisor, member, target, validatedTarget, resolve, policy, onFrame, gate, onEvent}) {
  const handle = await supervisor.start(member, target);
  const channel = {
    send: message => handle.send(message),
    sendSecret: buffer => handle.sendSecret(buffer),
    close: () => handle.close?.()
  };
  const session = createRdpSession({channel, gate, onEvent});
  let metadata;
  handle.subscribe(({kind, value}) => {
    if (kind === "control") {
      if (value.type === "frame") metadata = value;
      session.onWorkerMessage(value);
    } else if (metadata) {
      const described = metadata;
      metadata = undefined;
      onFrame?.({...described, pixels: value});
    }
  });
  handle.closing.then(reason => {
    metadata = undefined;
    session.onWorkerClosed(reason);
  });
  if (validatedTarget === undefined) return {session, handle};
  const connection = session.connect(validatedTarget, {resolve, policy});
  void connection.then(code => {
    if (code !== "AUTH_REQUIRED") return handle.close();
  }).catch(() => {
    // The handle reports any cleanup failure via its closed promise.
  });
  return {session, handle, connection};
}
