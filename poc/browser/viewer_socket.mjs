// The viewer driver (viewer_driver.mjs) across a process boundary, over one owner-only Unix socket per lease. The worker side
// serves a driver; the Gateway side returns an object with the same methods, so native_human_channel.mjs cannot tell the two
// apart. Frames and input never pass a Node Core: the Gateway holds the only connection, and a lost connection revokes the
// lease (fail closed, viewport restored by the driver's own end()).
//
// Wire: type(1) | id(4, BE) | length(4, BE) | payload. CALL is JSON {method,args}; REPLY is JSON {value}; FRAME is
// width(2) height(2) followed by the JPEG bytes; STOPPED, ENDED carry {}; WROTE is JSON {count}. One request per id.
import net from "node:net";
import {chmod,unlink} from "node:fs/promises";

const CALL=1, REPLY=2, FRAME=3, STOPPED=4, ENDED=5, WROTE=6;
const limit=5*1024*1024;
// What the Gateway may ask of a driver. Anything else is refused, and so is a frame larger than any real JPEG.
const calls=new Set(["readiness","loadIssue","tabs","openStream","paint","switchTab","viewport","input","giveBack","cancel","end","stopStream"]);

function encode(type,id,payload){
  const body=Buffer.isBuffer(payload)?payload:Buffer.from(JSON.stringify(payload??{}));
  const head=Buffer.allocUnsafe(9);
  head.writeUInt8(type,0);head.writeUInt32BE(id,1);head.writeUInt32BE(body.length,5);
  return [head,body];
}
function reader(socket,onMessage){
  let pending=Buffer.alloc(0);
  socket.on("data",chunk=>{
    pending=pending.length?Buffer.concat([pending,chunk]):chunk;
    for(;;){
      if(pending.length<9)return;
      const length=pending.readUInt32BE(5);
      if(length>limit){socket.destroy();return;}
      if(pending.length<9+length)return;
      const message={type:pending.readUInt8(0),id:pending.readUInt32BE(1),payload:pending.subarray(9,9+length)};
      pending=pending.subarray(9+length);
      try{onMessage(message);}catch{socket.destroy();return;}
    }
  });
}

// Worker side. `attachDriver({onEnded})` creates the driver (host.attach in the worker) so the lease end is reported.
export async function serveViewerDriver({path,attachDriver}){
  let connection=null,ended=false,inflight=0;
  // The lease can end during a call (return control ends it by design). The caller still gets that call's answer, then ENDED.
  const finishConnection=()=>{
    if(!ended||inflight>0)return;
    try{if(connection&&!connection.destroyed)connection.end(Buffer.concat(encode(ENDED,0)));}catch{}
  };
  const driver=attachDriver({onEnded:()=>{ended=true;finishConnection();}});
  let opened=null;
  const server=net.createServer(socket=>{
    // One Gateway connection per lease. A second or late connection is refused.
    if(connection||ended){socket.destroy();return;}
    connection=socket;
    let latest=null,stream=null;
    const send=(type,id,payload)=>{if(!socket.destroyed)for(const part of encode(type,id,payload))socket.write(part);};
    const flush=()=>{
      if(!latest||socket.destroyed||socket.writableNeedDrain)return;
      const {data,width,height}=latest;latest=null;
      const head=Buffer.allocUnsafe(4);head.writeUInt16BE(width,0);head.writeUInt16BE(height,2);
      send(FRAME,0,Buffer.concat([head,data]));
    };
    socket.on("drain",flush);
    // The Gateway going away ends the lease: no viewer without an owner.
    socket.once("close",()=>{void driver.end().catch(()=>{});});
    socket.on("error",()=>{});
    reader(socket,({type,id,payload})=>{
      if(type===WROTE){stream?.wrote(JSON.parse(payload.toString()).count);return;}
      if(type!==CALL)throw Error("Unexpected viewer message");
      const {method,args}=JSON.parse(payload.toString());
      if(!calls.has(method)||!Array.isArray(args))throw Error("Unexpected viewer call");
      inflight++;
      void (async()=>{
        let value;
        try{
          if(method==="openStream"){
            const answer=driver.openStream({
              // Latest frame wins while the socket is full, as in the HTTP framing.
              onFrame:frame=>{latest=frame;flush();},
              onStopped:()=>{latest=null;stream=null;send(STOPPED,0);}
            });
            stream=answer.stream??null;
            const {stream:_stream,...plain}=answer;
            value=plain;
          }else if(method==="tabs")value=driver.tabs();
          else if(method==="loadIssue")value=driver.loadIssue()??null;
          else if(method==="paint")value=driver.paint(args[0]);
          else if(method==="stopStream"){await stream?.stop();value=true;}
          else value=await driver[method](...args);
        }catch{value=method==="input"?{status:502}:null;}
        send(REPLY,id,{value:value===undefined?null:value});
        inflight--;
        finishConnection();
      })();
    });
  });
  await new Promise((resolve,reject)=>{server.once("error",reject);server.listen(path,resolve);});
  await chmod(path,0o600);
  opened=server;
  return Object.freeze({driver,path,async close(){
    await driver.end().catch(()=>{});
    connection?.destroy();
    await new Promise(resolve=>opened.close(resolve));
    await unlink(path).catch(()=>{});
  }});
}

// Gateway side. Resolves once connected; the returned object answers like a local driver.
export async function connectViewerDriver({path}){
  const socket=net.createConnection(path);
  await new Promise((resolve,reject)=>{socket.once("connect",resolve);socket.once("error",reject);});
  const lease=new AbortController();
  let next=1,live=true,stream=null,lastIssue=null;
  const waiting=new Map();
  const finish=()=>{
    if(!live)return;
    live=false;
    lease.abort();
    stream?.stopped();
    for(const {resolve} of waiting.values())resolve(undefined);
    waiting.clear();
  };
  socket.on("error",()=>{});
  socket.on("close",finish);
  reader(socket,({type,id,payload})=>{
    if(type===REPLY){const entry=waiting.get(id);if(entry){waiting.delete(id);entry.resolve(JSON.parse(payload.toString()).value);}return;}
    if(type===FRAME){
      if(payload.length<6)return;
      stream?.frame({width:payload.readUInt16BE(0),height:payload.readUInt16BE(2),data:payload.subarray(4)});
      return;
    }
    if(type===STOPPED){stream?.stopped();return;}
    if(type===ENDED)finish();
  });
  const call=(method,...args)=>{
    if(!live||socket.destroyed)return Promise.resolve(undefined);
    const id=next++;
    return new Promise(resolve=>{
      waiting.set(id,{resolve});
      for(const part of encode(CALL,id,{method,args}))socket.write(part);
    });
  };
  const status=async(method,...args)=>(await call(method,...args))??502;
  return Object.freeze({
    live:()=>live,
    signal:lease.signal,
    hasTabs:()=>false,
    tabs:()=>call("tabs"),
    loadIssue:()=>lastIssue,
    async readiness(options){
      const ready=(await call("readiness",options??{}))===true;
      // The advisory is read after the answer so the Gateway can set its headers synchronously.
      if(!ready)lastIssue=(await call("loadIssue"))??null;
      return ready;
    },
    async openStream({onFrame,onStopped}){
      const answer=await call("openStream");
      if(!answer||answer.status!==200)return {status:answer?.status??502};
      let stopped=false;
      const handle={
        frame:onFrame,
        stopped:()=>{if(stopped)return;stopped=true;stream=null;try{onStopped?.();}catch{}},
        stop:()=>{handle.stopped();return call("stopStream").then(()=>undefined);},
        open:()=>!stopped,current:()=>!stopped&&live,
        wrote:count=>{if(live&&!socket.destroyed)for(const part of encode(WROTE,0,{count}))socket.write(part);}
      };
      stream=handle;
      return {...answer,stream:handle};
    },
    paint:input=>status("paint",input),
    switchTab:input=>status("switchTab",input),
    viewport:input=>status("viewport",input),
    input:async(body,acknowledged)=>(await call("input",body,acknowledged))??{status:502},
    giveBack:()=>status("giveBack"),
    cancel:()=>status("cancel"),
    end:async()=>(await call("end"))===true,
    streamFailed:()=>false,
    // Drops the connection. The worker side treats that as the end of the lease.
    disconnect:()=>socket.destroy()
  });
}
