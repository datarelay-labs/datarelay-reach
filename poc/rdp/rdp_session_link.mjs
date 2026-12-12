import {createRdpSession} from "./rdp_session.mjs";

/**
 * Connects one supervised worker to one session: inputs go out through the worker's closed control vocabulary, results and
 * frame sizes come back into the gate, raw pixels go to `onFrame`, and the worker's closure closes the session.
 */
export async function openRdpSession({supervisor, member, target, onFrame, gate}) {
  const handle = await supervisor.start(member, target);
  const session = createRdpSession({channel: {send: message => handle.send(message)}, ...(gate ? {gate} : {})});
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
  handle.closed.then(reason => session.onWorkerClosed(reason));
  return {session, handle};
}
