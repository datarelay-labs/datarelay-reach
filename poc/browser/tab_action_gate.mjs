// Native download accounting is context-wide, so overlapping page ACTIONS in
// different tabs are refused: one tab's completed download must not be
// associated with another tab's result. Reads (observe, capture, preview,
// inspection, scroll, ready) start no download and wait on their own page
// (UNIVERSAL_BROWSER C21), so they neither wait for nor hold another tab.
export const TAB_READS=Object.freeze(["observe","snapshot","capture","preview","inspect_ref","scroll","ready"]);
export function createTabActionGate(){
  let actionPage=null,live=0,actions=0,exclusive=false;
  const busy=()=>({status:"BROWSER_BUSY",data:{hint:"Wait for the current operation, then reobserve the page before acting."}});
  return Object.freeze({
    // Any call in flight, read or action: the sign-in hand-back waits for all of them.
    active:()=>live>0,
    // Native requests use the authenticated page and may modify its server-side
    // state. Exclude every concurrent browser call, including same-tab reads.
    exclusive:async(fn)=>{
      if(live>0)return busy();
      exclusive=true;live++;
      try{return await fn();}
      finally{live--;exclusive=false;}
    },
    wrap:(candidate,name,fn)=>async(...args)=>{
      if(exclusive)return busy();
      const read=TAB_READS.includes(name);
      if(!read){
        if(actionPage&&actionPage!==candidate)return busy();
        actionPage=candidate;actions++;
      }
      live++;
      try{return await fn(...args);}
      finally{live--;if(!read&&--actions===0)actionPage=null;}
    }
  });
}
