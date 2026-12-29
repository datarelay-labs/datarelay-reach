// Standalone Playwright baseline. The runner supplies Reach's public limits.
import {createHash,randomUUID} from "node:crypto";
import {setTimeout as delay} from "node:timers/promises";

const clickable=new Set("button link tab menuitem menuitemcheckbox menuitemradio treeitem checkbox radio combobox listbox option switch slider".split(" "));
const controls=new Set("button link tab menuitem menuitemcheckbox menuitemradio treeitem checkbox radio combobox listbox option textbox searchbox switch slider spinbutton".split(" "));
const candidates='a[href], area[href], button, input:not([type=hidden]), select, textarea, summary, [role], [tabindex], [onclick], [contenteditable]:not([contenteditable=false])';
const forbidden=()=>({status:"FORBIDDEN",data:{credential_isolation:"unavailable"}});
const stale=reason=>({status:"STALE_REFERENCE",data:{reason}});
const unavailable=()=>({status:"SURFACE_NOT_OBSERVED"});
const ok=data=>({status:"OK",data:{surface:"page",...data}});
const byteLength=value=>Buffer.byteLength(JSON.stringify(value));

// Read the public YAML snapshot's node keys. Playwright quotes keys containing
// YAML punctuation with single quotes and escapes an accessible name as JSON.
function snapshotNodes(snapshot){
  return snapshot.split("\n").flatMap(line=>{
    const row=/^(\s*)- (.*)$/u.exec(line);
    if(!row)return [];
    const key=row[2].replace(/:\s*$/u,"").replace(/^'(.*)'$/u,(_,value)=>value.replaceAll("''","'"));
    const match=/^([\w-]+)(?: ("(?:[^"\\]|\\.)*"|\/[^\n]*?\/))?(?=\s|$)(.*)$/u.exec(key);
    if(!match)return [];
    const [,role,label,flags]=match;
    const name=label?.startsWith('"')?JSON.parse(label):label??"";
    const state={};
    for(const flag of ["disabled","checked","expanded","selected","pressed","invalid"]){
      if(flags.includes("["+flag+"]"))state[flag]=true;
      else if(flags.includes("["+flag+"=mixed]"))state[flag]="mixed";
    }
    return [{role,name,depth:row[1].length/2,state}];
  });
}

async function poll(until,sample){
  do{
    const remaining=Math.max(1,Math.ceil(until-performance.now()));
    let timer;
    try{
      const observed=await Promise.race([sample().then(value=>({value})),
        new Promise(resolve=>{timer=setTimeout(()=>resolve(null),remaining);})]);
      if(!observed||observed.value)return observed?.value??false;
    }finally{clearTimeout(timer);}
    const pause=Math.min(25,Math.max(0,until-performance.now()));
    if(pause>0)await delay(pause);
  }while(performance.now()<until);
  return false;
}

export function createEquivalentRaw(page,{origin,limits,denseNodeThreshold,credentialSelector}){
  let active;
  let frameGeneration=0,documentGeneration=0;
  page.on("frameattached",()=>frameGeneration++);
  page.on("framedetached",()=>frameGeneration++);
  page.on("framenavigated",frame=>{
    frameGeneration++;
    if(frame===page.mainFrame())documentGeneration++;
  });

  const inScope=()=>new URL(page.url()).origin===origin;
  const destination=target=>{
    if(target?.surface!=="page"||typeof target.path!=="string"||!target.path.startsWith("/"))return null;
    const url=new URL(target.path,origin);
    return url.origin===origin?url:null;
  };
  const release=async refs=>Promise.all([...refs.values()].map(({handle})=>handle.dispose().catch(()=>{})));
  async function scan(){
    const generation=frameGeneration;
    let timer;
    try{
      const frames=page.frames();
      const checks=await Promise.race([
        Promise.all(frames.map(async frame=>{
          const [credentials,owners]=await Promise.all([
            frame.locator(credentialSelector).count(),
            frame.locator("iframe, frame").count()
          ]);
          return credentials===0&&owners===frame.childFrames().length&&
            (frame===page.mainFrame()||await frame.locator("html").count()===1);
        })),
        new Promise(resolve=>{timer=setTimeout(()=>resolve([]),limits.timeout);})
      ]);
      // Synthetic benchmark pages must be credential free. Treat a positive
      // scan as a refusal too, so no derived content can leave this adapter.
      return frames.length>0&&checks.length===frames.length&&checks.every(Boolean)&&generation===frameGeneration?
        {frames,generation}:null;
    }catch{return null;}finally{clearTimeout(timer);}
  }

  async function measureWitnesses(witnesses=[]){
    const idle=page.locator(':not([aria-busy="true"], [aria-busy="true"] *)');
    return Promise.all(witnesses.map(async({role,name,selected})=>{
      const visible=page.getByRole(role,{name,exact:true,selected}).filter({visible:true});
      const count=await visible.count();
      return {absent:count===0,ready:count===1&&await visible.and(idle).count()===1};
    }));
  }
  function expectInScope(expect){
    const target=expect?.target??(expect?.path?{surface:"page",path:expect.path}:null);
    return inScope()&&(!target||destination(target)?.pathname===new URL(page.url()).pathname);
  }
  function expectation(expect,matched){
    if(!expect)return {};
    const unmet=expect.witnesses.filter((_,index)=>!matched[index]);
    return unmet.length?{expected:false,unmet_witnesses:unmet}:{expected:true};
  }
  const snapshotOptions={mode:"ai",depth:1,timeout:limits.timeout};
  async function readControl(locator){
    const nodes=snapshotNodes(await locator.ariaSnapshot(snapshotOptions));
    return nodes[0]?.depth===0?nodes[0]:null;
  }
  const identity=handle=>handle.evaluate(node=>({
    connected:node.isConnected,href:node.href??null,
    pointer:getComputedStyle(node).cursor==="pointer",
    text:node.innerText?.replace(/\s+/gu," ").trim()??""
  }));
  const clean=value=>Array.from(value.replace(/[\x00-\x1f\x7f-\x9f]/gu," ").trim()).slice(0,limits.text).join("");

  // Use public locators to get CSS-addressable candidates, then get their
  // accessible role/name from Chromium. The handles are pinned privately.
  async function project(frame,dense,refs){
    const selectors=await frame.locator("html").evaluate((_root,{selector,dense,limit})=>{
      const found=[];
      function visit(root,prefix){
        let index=0;
        for(const node of root.children){
          index++;
          const path=prefix+"> :nth-child("+index+")";
          const box=node.getBoundingClientRect();
          const inViewport=box.left<innerWidth&&box.top<innerHeight&&box.right>0&&box.bottom>0;
          const visible=box.width>0&&box.height>0&&node.checkVisibility({visibilityProperty:true})&&
            !node.closest('[aria-hidden="true"], [inert]');
          const pointer=visible&&getComputedStyle(node).cursor==="pointer"&&
            (!node.parentElement||getComputedStyle(node.parentElement).cursor!=="pointer");
          if(visible&&(node.matches(selector)||pointer)&&(!dense||inViewport))found.push({path,pointer});
          if(found.length>=limit)return;
          visit(node,path);
          if(found.length>=limit)return;
          if(node.shadowRoot&&!dense)visit(node.shadowRoot,path+" ");
          if(found.length>=limit)return;
        }
      }
      visit(document.body,"body ");
      return found;
    },{selector:candidates,dense,limit:dense?limits.nodes:Math.max(limits.nodes,denseNodeThreshold)},{timeout:limits.timeout});
    const items=[];
    for(const {path,pointer} of selectors){
      const locator=frame.locator(path);
      const handle=await locator.elementHandle({timeout:limits.timeout});
      if(!handle)continue;
      let keep=false;
      try{
        const aria=await readControl(locator);
        const generic=pointer&&(!aria||aria.role==="generic");
        if(!generic&&!controls.has(aria?.role))continue;
        const box=await handle.boundingBox();
        if(!box?.width||!box?.height)continue;
        const saved=await identity(handle);
        if(!saved.connected)continue;
        const ref=randomUUID();
        const role=generic?"generic":aria.role;
        const name=aria?.name??"";
        items.push({role,depth:0,...(name&&!generic?{name:clean(name)}:{}),
          ...(generic?{clickable:true,text:clean(saved.text)}:{}),...aria?.state,box,ref});
        refs.set(ref,{handle,frame,saved,role,name,generic});
        keep=true;
      }finally{if(!keep)await handle.dispose();}
    }
    return items;
  }

  function observationPage(state,start){
    const data={...state.envelope,items:[],next_cursor:null};
    const cursor=randomUUID();
    let bytes=byteLength({...data,next_cursor:cursor,format:"full"});
    for(const item of state.projected.slice(start)){
      bytes+=byteLength(item)+1;
      if(data.items.length>=limits.nodes||bytes>limits.bytes){
        data.truncated=true;
        data.next_cursor=cursor;
        break;
      }
      data.items.push(item);
      if(item.ref)state.exposed.add(item.ref);
    }
    state.cursor=data.next_cursor;
    state.offset=start+data.items.length;
    return {status:"OK",data};
  }

  async function observe({view,cursor}){
    if(cursor!==undefined){
      if(!active||active.cursor!==cursor||active.envelope.view!==view||
         active.frameGeneration!==frameGeneration||Date.now()>=active.expires)return stale("observation_changed");
      if((await scan())?.generation!==active.frameGeneration)return forbidden();
      return observationPage(active,active.offset);
    }
    if(!["interactive","compact"].includes(view))return {status:"INVALID_INPUT"};
    if(active)await release(active.refs);
    active=undefined;
    if(!inScope())return unavailable();
    const start=performance.now(),before=await scan();
    if(!before)return forbidden();
    const revision=randomUUID(),refs=new Map();
    try{
      const nodes=await page.locator("html").evaluate(()=>document.querySelectorAll("*").length,
        undefined,{timeout:limits.timeout});
      const dense=nodes>denseNodeThreshold;
      const projected=dense&&view==="compact"?[]:
        (await Promise.all((dense?[page.mainFrame()]:before.frames).map(frame=>project(frame,dense,refs)))).flat();
      if(view==="compact"&&!dense){
        const tree=snapshotNodes(await page.locator("body").ariaSnapshot({mode:"ai",depth:24,timeout:limits.timeout}));
        projected.push(...tree.filter(item=>!controls.has(item.role)&&item.role!=="generic").map(
          ({role,name,depth,state})=>({role,depth,...(name?{name:clean(name)}:{}),...state})));
      }
      const after=await scan();
      if(after?.generation!==before.generation)return forbidden();
      const data={surface:"page",revision,view,items:[],truncated:dense,next_cursor:null,
        counts:{items:projected.length,dom_nodes:nodes,credential_fields:0},credential_fields:0,
        snapshot_ms:Math.ceil(performance.now()-start),render:{state:"READY"},
        ...(dense?{reason:view==="compact"?"dense_page":"viewport_scope"}:{})};
      active={revision,refs,documentGeneration,frameGeneration,expires:Date.now()+limits.ttlMs,
        projected,envelope:data,exposed:new Set()};
      return observationPage(active,0);
    }catch{return {status:"OBSERVATION_FAILED"};}
    finally{if(!active)await release(refs);}
  }

  async function act_ref({kind,revision,ref,expect}){
    if(kind!=="click")return {status:"INVALID_INPUT"};
    if(active?.revision!==revision)return stale("superseded");
    if(active.documentGeneration!==documentGeneration||active.frameGeneration!==frameGeneration)return stale("document_changed");
    if(Date.now()>=active.expires)return stale("expired");
    const target=active.refs.get(ref);
    if(!target||!active.exposed.has(ref))return stale("unknown_reference");
    if(!await scan())return forbidden();
    let mark;
    let dispatched=false;
    try{
      const {handle,frame,saved,role,name,generic}=target;
      const now=await identity(handle).catch(()=>null);
      if(!now?.connected)return stale("element_gone");
      const sameControl=generic?now.pointer&&now.text===saved.text:
        await frame.getByRole(role,{name,exact:true}).evaluateAll((nodes,selected)=>nodes.includes(selected),handle)
          .catch(()=>false);
      if(now.href!==saved.href||!sameControl)return stale("element_changed");
      if(!generic&&!clickable.has(role))return {status:"INVALID_INPUT"};
      if(!await handle.isEnabled())return {status:"CONTROL_NOT_READY"};
      const url=page.url(),generation=documentGeneration;
      const before=await measureWitnesses(expect?.witnesses);
      mark=await handle.evaluateHandle(node=>{
        let changed=false;
        const observer=new MutationObserver(()=>{changed=true;});
        function observe(root){
          observer.observe(root,{subtree:true,childList:true,attributes:true,characterData:true});
          for(const child of root.querySelectorAll("*"))if(child.shadowRoot)observe(child.shadowRoot);
        }
        observe(node.ownerDocument);
        return {changed:()=>changed,stop:()=>observer.disconnect()};
      });
      const dispatch=performance.now();
      await handle.click({timeout:limits.timeout});
      dispatched=true;
      let facts={dispatched,...expectation(expect,[])};
      await poll((expect?.wait_ms===undefined?performance.now():dispatch)+Math.min(expect?.wait_ms??3000,3000),async()=>{
        const document_changed=generation!==documentGeneration;
        const route_changed=url!==page.url();
        const dom_changed=!document_changed&&await mark.evaluate(probe=>probe.changed()).catch(()=>false);
        const matched=await measureWitnesses(expect?.witnesses);
        const changed=document_changed||route_changed||dom_changed;
        const expected=expectation(expect,matched.map(({ready},index)=>changed&&expectInScope(expect)&&before[index].absent&&ready));
        facts={dispatched,document_changed,route_changed,dom_changed,...expected};
        return expected.expected===true||(!expect&&changed);
      });
      if(!await scan())return forbidden();
      if(!inScope())return unavailable();
      if(facts.document_changed||facts.route_changed||facts.dom_changed||facts.expected)
        return ok({ref,outcome:"DISPATCHED",outcome_detail:facts.expected?"expected_result":"dispatched",outcome_facts:facts});
      return {status:"OUTCOME_UNVERIFIED",data:{outcome_detail:"outcome_unverified",outcome_facts:facts}};
    }catch{
      return {status:"OUTCOME_UNVERIFIED",data:{outcome_detail:"outcome_unverified",outcome_facts:{dispatched}}};
    }finally{
      if(mark){
        await mark.evaluate(probe=>probe.stop()).catch(()=>{});
        await mark.dispose().catch(()=>{});
      }
    }
  }

  async function navigate(input){
    const url=destination(input);
    if(!url)return {status:"INVALID_INPUT"};
    try{
      const before=await measureWitnesses(input.expect?.witnesses);
      const response=await page.goto(url.href,{waitUntil:"domcontentloaded",timeout:15000});
      if(!inScope())return unavailable();
      if(!response?.ok())return {status:response?.status()>=500?"UPSTREAM_ERROR":"SURFACE_NOT_OBSERVED"};
      if(!await scan())return forbidden();
      let facts=expectation(input.expect,[]);
      await poll(performance.now()+Math.min(input.expect?.wait_ms??3000,3000),async()=>{
        const matches=await measureWitnesses(input.expect?.witnesses);
        facts=expectation(input.expect,matches.map(({ready},index)=>expectInScope(input.expect)&&before[index].absent&&ready));
        return facts.expected!==false;
      });
      return ok({outcome_detail:facts.expected?"expected_result":"destination_reached",outcome_facts:facts});
    }catch{return {status:"UPSTREAM_ERROR"};}
  }

  async function ready(input){
    const url=destination(input.target);
    if(!url)return {status:"INVALID_INPUT"};
    const current=()=>inScope()&&new URL(page.url()).pathname===url.pathname;
    if(!current())return unavailable();
    const started=performance.now();
    const before=await scan();
    if(!before)return forbidden();
    let matches=input.witnesses.map(()=>({ready:false})),busy,rendering;
    const ready=await poll(started+input.wait_ms,async()=>{
      [matches,busy,rendering]=await Promise.all([measureWitnesses(input.witnesses),
        page.locator('[aria-busy="true"]:visible').count(),
        page.locator("html").evaluate(()=>document.readyState!=="loading"&&
          document.fonts.status!=="loading"&&Array.from(document.images).every(img=>
            img.complete||img.loading==="lazy"||!img.checkVisibility()),undefined,{timeout:limits.timeout})]);
      return current()&&rendering&&!busy&&matches.every(match=>match.ready)&&performance.now()-started>=(input.quiet_ms??0);
    });
    if(!current())return unavailable();
    if((await scan())?.generation!==before.generation)return forbidden();
    const state=ready?"READY":matches.every(match=>match.ready)?"STILL_LOADING":"PARTIAL";
    return ok({state,reached_level:ready?"task_semantic":"app_data",
      pending:ready?[]:[busy?"loading_indicators":!rendering?"rendering":"semantic_witness"],busy_regions:[],
      ...(ready?{}:{reason:busy?"busy_region":"witness_not_unique_or_missing"}),
      witnesses_confirmed:matches.filter(match=>match.ready).length,witnesses_required:matches.length,
      witnesses_matched:input.witnesses.filter((_,index)=>matches[index].ready),elapsed_ms:Math.ceil(performance.now()-started)});
  }

  async function capture({kind}){
    if(kind!=="viewport")return {status:"INVALID_INPUT"};
    if(!inScope())return unavailable();
    const before=await scan();
    if(!before)return forbidden();
    try{
      const original=await page.screenshot({type:"png",animations:"disabled",timeout:limits.timeout});
      if((await scan())?.generation!==before.generation)return forbidden();
      const size=page.viewportSize();
      return {...ok({id:randomUUID(),kind:"capture",mime_type:"image/png",scope:{origin,surface:"page"},...size,
        bytes:original.length,sha256:createHash("sha256").update(original).digest("hex")}),original};
    }catch{return {status:"CAPTURE_FAILED"};}
  }

  return {observe,act_ref,navigate,ready,capture};
}
