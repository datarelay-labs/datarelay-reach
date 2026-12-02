import {createSemanticObserver} from "./playwright_semantics.mjs";
import {renderOriginalPng,validCapture} from "./playwright_capture.mjs";
// Product routes reviewed against the deployed DP reference. Only fixed same
// origin addresses are constructed here. The relay separately checks effects.
const surfaces=Object.freeze({
 dashboard:"/home",
 alerts:"/alerts",
 cases:"/cases",
 sensors:"/system/collect/sensors",
 panoramic:"/investigate/panoramic/suspect_private",
 threat_hunting:"/investigate/threat-hunting"
});
const controls=Object.freeze({
 content_search:{surfaces:["dashboard"],locator:page=>page.getByPlaceholder("Content Search",{exact:true})
   .and(page.locator('input:is([type="text"],[type="search"],:not([type]))')),editable:true},
 search:{surfaces:["dashboard","alerts"],locator:page=>page.getByRole("button",{name:"Search",exact:true})},
 analysis:{surfaces:["cases","case_detail"],locator:page=>page.getByRole("tab",{name:"Analysis",exact:true})},
 timeline:{surfaces:["cases","case_detail"],locator:page=>page.getByRole("tab",{name:"Timeline",exact:true})}
});
const exact=(value,fields)=>value&&Object.getPrototypeOf(value)===Object.prototype&&
  Reflect.ownKeys(value).length===fields.length&&fields.every(key=>Object.hasOwn(value,key));
const text=value=>typeof value==="string"&&value.length<=256&&!/[\x00-\x1f\x7f-\x9f]/u.test(value);
const opaque=value=>typeof value==="string"&&/^[a-f0-9-]{36}$/u.test(value);
const reviewedRefActions=Object.freeze({select:["analysis","timeline"],fill:["content_search"],wait:[],open:[]});
const witnessRoles=new Set(["heading","tab","region","status","columnheader","rowheader","cell","button"]);
const credentialSelector='iframe, frameset, input[type="password"], input[autocomplete*="password"], input[autocomplete="one-time-code"]';
const timeout=5000;
const batchMaxSteps=4,batchDeadlineMs=30000;
const byPath=new Map(Object.entries(surfaces).map(([surface,path])=>[path,surface]));
function validObject(input){
  if(exact(input,["kind"]))return ["case","alert","dashboard"].includes(input.kind);
  if(exact(input,["kind","counter"])&&input.kind==="dashboard"){
    const counter=input.counter,hasDensity=Object.hasOwn(counter??{},"density");
    return exact(counter,["chart_id","start","end",...(hasDensity?["density"]:[])])&&
      typeof counter.chart_id==="string"&&idPattern.test(counter.chart_id)&&
      Number.isSafeInteger(counter.start)&&Number.isSafeInteger(counter.end)&&
      counter.start>=0&&counter.end>counter.start&&counter.end<=Date.now()&&
      (!hasDensity||[12,16,24].includes(counter.density));
  }
  return exact(input,["kind","alert"])&&input.kind==="case"&&exact(input.alert,["id","index"])&&
    typeof input.alert.id==="string"&&idPattern.test(input.alert.id)&&typeof input.alert.index==="string"&&
    /^aella-ser-[a-z0-9_.-]{1,123}$/u.test(input.alert.index);
}

const idPattern=/^[A-Za-z0-9_-]{1,128}$/;
const indexPattern=/^aella-[A-Za-z0-9_.-]{1,127}$/;
const casePath=/^\/cases\/case-detail\/[A-Za-z0-9_-]{1,128}(?:&view=[A-Za-z0-9_-]+)?$/;
const alertPath=/^\/alerts\/alert\/aella-[A-Za-z0-9_.-]{1,127}\/[A-Za-z0-9_-]{1,128}$/;
const dashboardHubPath=/^\/dashboards\/visualize\/([A-Za-z0-9_-]{1,128})$/u;
const dashboardClassicPath="/visualize/creation/dashboards/custom";
function dashboardReference(path,search){
 const hub=dashboardHubPath.exec(path);
 if(hub&&!search)return {id:hub[1],view:"hub"};
 if(path===dashboardClassicPath){
   const id=/^\?dashboard=([A-Za-z0-9_-]{1,128})$/u.exec(search)?.[1];
   if(id)return {id,view:"classic"};
 }
 return null;
}
export function matchBrowserSurface(path,search=""){
 if(dashboardReference(path,search))return "dashboard_detail";
 return byPath.get(path)??(casePath.test(path)?"case_detail":alertPath.test(path)?"alert_detail":null);
}

function navigationTarget(input){
 if(!input||typeof input.surface!=="string")return null;
 if(input.surface==="dashboard_detail"){
   if(!exact(input,["surface","id","view"])||typeof input.id!=="string"||!idPattern.test(input.id)||
      !["hub","classic"].includes(input.view))return null;
   return input.view==="hub"?"/dashboards/visualize/"+input.id:dashboardClassicPath+"?dashboard="+input.id;
 }
 if(input.surface==="case_detail"){
   if(!exact(input,["surface","id"])||typeof input.id!=="string"||!idPattern.test(input.id))return null;
   return "/cases/case-detail/"+input.id;
 }
 if(input.surface==="alert_detail"){
   if(!exact(input,["surface","id","index"])||typeof input.id!=="string"||!idPattern.test(input.id)||
      typeof input.index!=="string"||!indexPattern.test(input.index))return null;
   return "/alerts/alert/"+input.index+"/"+input.id;
 }
 return exact(input,["surface"])&&Object.hasOwn(surfaces,input.surface)?surfaces[input.surface]:null;
}

function describeSurface({pathname,search}){
  const surface=matchBrowserSurface(pathname,search);
  if(!surface)return null;
  const parts=pathname.split("/");
  if(surface==="dashboard_detail")return {surface,object:{kind:"dashboard",...dashboardReference(pathname,search)}};
  if(surface==="case_detail")return {surface,object:{kind:"case",id:parts[3].split("&view=")[0]}};
  if(surface==="alert_detail")return {surface,object:{kind:"alert",id:parts[4],index:parts[3]}};
  return {surface};
}

function reviewedLink(href,resolved,base,origin){
  if(typeof href!=="string"||!href||href.length>2048)return null;
  let url;
  try{url=new URL(href,base);}catch{return null;}
  if(url.href!==resolved||url.origin!==origin||url.username||url.password||url.hash)return null;
  const shown=describeSurface(url);
  if(!shown)return null;
  const {surface,object}=shown;
  const target=object?{surface,id:object.id,...(object.index?{index:object.index}:{}),...(object.view?{view:object.view}:{})}:{surface};
  return navigationTarget(target)===url.pathname+url.search?target:null;
}

const validAction=input=>typeof input?.kind==="string"&&Object.hasOwn(reviewedRefActions,input.kind)&&
  exact(input,["kind","revision","ref",...(input.kind==="fill"?["text"]:[])])&&
  opaque(input.revision)&&opaque(input.ref)&&(input.kind!=="fill"||text(input.text));
const validObserve=input=>exact(input,["view",...(Object.hasOwn(input??{},"since")?["since"]:[])])&&
  ["compact","interactive"].includes(input.view)&&(!Object.hasOwn(input,"since")||opaque(input.since));
const validReady=input=>exact(input,["target","witnesses","wait_ms"])&&navigationTarget(input.target)&&
  Number.isInteger(input.wait_ms)&&input.wait_ms>=0&&input.wait_ms<=timeout&&
  Array.isArray(input.witnesses)&&input.witnesses.length>=1&&input.witnesses.length<=3&&
  input.witnesses.every(witness=>exact(witness,["role","name",...(Object.hasOwn(witness??{},"selected")?["selected"]:[])])&&
    witnessRoles.has(witness.role)&&text(witness.name)&&!!witness.name.trim()&&
    (!Object.hasOwn(witness,"selected")||(witness.role==="tab"&&typeof witness.selected==="boolean")));
const validBrowserCapture=input=>validCapture(input)&&(input.kind!=="element"||
  (typeof input.control==="string"&&Object.hasOwn(controls,input.control)));
const batchValidators=Object.freeze({navigate:navigationTarget,ready:validReady,act_ref:validAction,observe:validObserve,
  capture:validBrowserCapture,inspect_object:validObject});
const invalid=()=>Promise.resolve({status:"INVALID_INPUT"});

export function createBrowserNavigation(page,origin,verify,{captureAllowed=()=>false,artifacts=null,deviceScaleFactor=1,readVisibleObject=null}={}){
  if(![1,2].includes(deviceScaleFactor))throw Error("Unsupported browser device scale factor");
  let busy=false,batchReservation=null,clientGeneration=0;
  const semantics=createSemanticObserver(page);
  function clearClientState(){
    clientGeneration++;
    semantics.invalidate();
  }
  function scope(){
    const url=new URL(page.url());
    return url.origin===origin?describeSurface(url):null;
  }
  const location=()=>scope()?.surface??null;
  function targetIsCurrent(target){
    const shown=scope();
    if(shown?.surface!==target.surface)return false;
    return ["id","index","view"].every(key=>shown.object?.[key]===target[key]);
  }
  function budget(limit,reservation){
    return reservation===null?limit:Math.max(1,Math.min(limit,Math.ceil(reservation.expires-performance.now())));
  }
  async function run(action,reservation=null){
    if(busy||batchReservation!==reservation)return {status:"BROWSER_BUSY"};
    const generation=reservation?.generation??clientGeneration;
    const authorized=async()=>(await verify()).authenticated===true&&generation===clientGeneration;
    busy=true;
    try{
      if(!await authorized())return {status:"AUTH_REQUIRED"};
      if(reservation&&performance.now()>=reservation.expires)return {status:"DEADLINE_REACHED"};
      if(reservation?.expect&&!targetIsCurrent(reservation.expect))return {status:"PRECONDITION_FAILED"};
      const result=await action();
      return await authorized()?result:{status:"AUTH_REQUIRED"};
    }catch{
      return await authorized()?{status:"BROWSER_UNAVAILABLE"}:{status:"AUTH_REQUIRED"};
    }finally{busy=false;}
  }
  function action(parameters,fields,validate,perform){
    if(!exact(parameters,["control",...fields])||typeof parameters.control!=="string"||
       !Object.hasOwn(controls,parameters.control)||!validate(parameters))return Promise.resolve({status:"INVALID_INPUT"});
    const input={...parameters},control=controls[input.control];
    return run(async()=>{
      const surface=location();
      if(!control.surfaces.includes(surface))return {status:"SURFACE_NOT_OBSERVED"};
      const locator=control.locator(page);
      if(await locator.count()!==1)return {status:"CONTROL_NOT_OBSERVED"};
      await perform(locator,input);
      const updated=location();
      return updated?{status:"OK",data:{surface:updated,control:input.control}}:{status:"SURFACE_NOT_OBSERVED"};
    });
  }
  async function matchesReviewed(element,reviewed,actionTimeout){
    if(await reviewed.count()!==1)return false;
    const candidate=await reviewed.elementHandle({timeout:actionTimeout});
    try{return await element.evaluate((node,other)=>node===other&&node.isConnected,candidate)&&await reviewed.count()===1;}
    finally{await candidate?.dispose();}
  }
  async function actRef(input,reservation=null){
    if(!validAction(input))return invalid();
    const actionTimeout=()=>budget(timeout,reservation);
    return run(()=>location()?semantics.resolve(input,scope,async({data,element,stillCurrent,matchesLink})=>{
      if(input.kind==="wait"){
        try{await element.waitForElementState("stable",{timeout:actionTimeout()});}catch{return {status:"CONTROL_NOT_READY"};}
        return await stillCurrent()?{status:"OK",data:{...data,outcome:"VISIBLE_STABLE"}}:{status:"STALE_REFERENCE"};
      }
      if(input.kind==="open"){
        if(data.role!=="link")return {status:"EFFECT_NOT_REVIEWED"};
        if(!data.enabled||!await element.isEnabled())return {status:"CONTROL_NOT_READY"};
        const link=await element.evaluate(node=>node instanceof HTMLAnchorElement&&!node.hasAttribute("download")?
          {href:node.getAttribute("href"),resolved:node.href}:null);
        const target=link&&reviewedLink(link.href,link.resolved,page.url(),origin);
        if(!target)return {status:"EFFECT_NOT_REVIEWED"};
        if(!matchesLink(link.href))return {status:"STALE_REFERENCE"};
        if(!await stillCurrent())return {status:"STALE_REFERENCE"};
        if(reservation&&performance.now()>=reservation.expires)return {status:"DEADLINE_REACHED"};
        // Navigate the reviewed GET target directly. A page's click handler
        // may run unrelated effects even when the href is otherwise allowed.
        try{
          const path=navigationTarget(target);
          const outcome=await followTarget(target,path,reservation);
          if(outcome.status!=="OK")return outcome;
          const current=new URL(page.url());
          return current.pathname+current.search===path&&!current.hash?outcome:{status:"SURFACE_NOT_OBSERVED"};
        }
        catch{return {status:"UPSTREAM_ERROR"};}
      }
      let matched;
      for(const id of reviewedRefActions[input.kind]){
        const control=controls[id];
        if(!control.surfaces.includes(data.surface))continue;
        const reviewed=control.locator(page);
        if(await matchesReviewed(element,reviewed,actionTimeout())){matched=reviewed;break;}
      }
      if(!matched)return {status:"EFFECT_NOT_REVIEWED"};
      if(!data.enabled||!await element.isEnabled())return {status:"CONTROL_NOT_READY"};
      try{
        if(input.kind==="select")await element.click({trial:true,timeout:actionTimeout()});
        else if(!await element.isEditable())return {status:"CONTROL_NOT_READY"};
      }catch{return {status:"CONTROL_NOT_READY"};}
      if(!await stillCurrent())return {status:"STALE_REFERENCE"};
      if(!await matchesReviewed(element,matched,actionTimeout()))return {status:"EFFECT_NOT_REVIEWED"};
      if(reservation&&performance.now()>=reservation.expires)return {status:"DEADLINE_REACHED"};
      const result=outcome=>({status:"OK",data:{surface:data.surface,...(data.object?{object:data.object}:{}),ref:data.ref,outcome}});
      try{
        if(input.kind==="select"){
          if(await element.getAttribute("aria-selected")==="true")
            return await stillCurrent()?result("ALREADY_SELECTED"):{status:"STALE_REFERENCE"};
          await element.click({timeout:actionTimeout()});
          const verified=await page.waitForFunction(node=>node.isConnected&&node.getAttribute("aria-selected")==="true",
            element,{timeout:actionTimeout()});
          await verified.dispose();
        }else{
          await element.fill(input.text,{timeout:actionTimeout()});
          if(await element.inputValue({timeout:actionTimeout()})!==input.text)return {status:"OUTCOME_UNVERIFIED"};
        }
        if(!await stillCurrent())return {status:"OUTCOME_UNVERIFIED"};
        return result(input.kind==="select"?"TAB_SELECTED":"VALUE_CONFIRMED");
      }catch{return {status:"OUTCOME_UNVERIFIED"};}
    }):{status:"SURFACE_NOT_OBSERVED"},reservation);
  }
  function ready(input,reservation=null){
    if(!validReady(input))return invalid();
    return run(async()=>{
      if(!targetIsCurrent(input.target))return {status:"SURFACE_NOT_OBSERVED"};
      const protectedView=()=>page.locator(credentialSelector).count();
      let navigated=false;
      const onNavigate=frame=>{if(frame===page.mainFrame())navigated=true;};
      page.on("framenavigated",onNavigate);
      try{
        if(await protectedView())return {status:"FORBIDDEN"};
        const idle=page.locator(':not([aria-busy="true"], [aria-busy="true"] *)');
        const candidates=input.witnesses.map(({role,name,selected})=>{
          const visible=page.getByRole(role,{name,exact:true,...(selected===undefined?{}:{selected})}).filter({visible:true});
          return {visible,ready:visible.and(idle)};
        });
        if(input.wait_ms>0)await Promise.allSettled(candidates.map(candidate=>candidate.ready.waitFor({
          state:"visible",timeout:budget(input.wait_ms,reservation)})));
        const results=await Promise.all(candidates.map(async({visible,ready})=>{
          const count=await visible.count();
          return {available:count===1,ready:count===1&&await ready.count()===1};
        }));
        if(await protectedView())return {status:"FORBIDDEN"};
        if(navigated||!targetIsCurrent(input.target))return {status:"SURFACE_NOT_OBSERVED"};
        const confirmed=results.filter(result=>result.ready).length;
        const state=confirmed===results.length?"READY":
          results.some(result=>result.available&&!result.ready)?"LOADING":"PARTIAL";
        return {status:"OK",data:{...scope(),state,witnesses_confirmed:confirmed,witnesses_required:results.length}};
      }finally{page.off("framenavigated",onNavigate);}
    },reservation);
  }
  function captureSurface(control,reservation,render){
    return run(async()=>{
      const shown=scope(),surface=shown?.surface;
      if(!surface||control&&!control.surfaces.includes(surface))return {status:"SURFACE_NOT_OBSERVED"};
      if(!artifacts||captureAllowed(surface)!==true)return {status:"FORBIDDEN"};
      const credentialView=page.locator(credentialSelector);
      let navigated=false;
      const navigation=frame=>{if(frame===page.mainFrame())navigated=true;};
      const stillCurrent=async()=>!navigated&&JSON.stringify(scope())===JSON.stringify(shown)&&!await credentialView.count()&&!navigated;
      const mask=page.locator('input, textarea, select, [contenteditable], [data-secret]');
      page.on?.("framenavigated",navigation);
      try{
        if(!await stillCurrent())return {status:"FORBIDDEN"};
        const output=await render({locator:control?.locator(page),mask,dpr:deviceScaleFactor,
          timeout:budget(timeout,reservation),stillCurrent});
        return await stillCurrent()?{...output,shown}:{status:"FORBIDDEN"};
      }finally{page.off?.("framenavigated",navigation);}
    },reservation);
  }
  async function capture(input,reservation=null){
    if(!validBrowserCapture(input))return invalid();
    const control=input.kind==="element"?controls[input.control]:null;
    const generation=clientGeneration;
    const output=await captureSurface(control,reservation,options=>renderOriginalPng(page,input,options));
    if(generation!==clientGeneration)return {status:"AUTH_REQUIRED"};
    return output.status==="OK"?artifacts.store(output.bytes,output.shown.surface,true,output.shown.object,
      output.expected&&{width:output.expected.width*output.dpr,height:output.expected.height*output.dpr}):{status:output.status};
  }
  async function preview(input){
    if(!exact(input,[]))return invalid();
    const generation=clientGeneration;
    const output=await captureSurface(null,null,async({mask,timeout:limit})=>{
      const size=page.viewportSize();
      if(!size||size.width>1280||size.height>720)return {status:"PREVIEW_TOO_LARGE"};
      const image=await page.screenshot({type:"jpeg",quality:65,scale:"css",animations:"disabled",mask:[mask],timeout:limit});
      if(image.length>512*1024)return {status:"PREVIEW_TOO_LARGE"};
      return {status:"OK",image,size};
    });
    if(generation!==clientGeneration)return {status:"AUTH_REQUIRED"};
    return output.status==="OK"?{status:"OK",image:output.image,data:{...output.shown,...output.size,masked:true}}:{status:output.status};
  }
  function inspectObject(input,reservation=null){
    if(!validObject(input))return invalid();
    return run(async()=>{
      const shown=scope(),object=shown?.object;
      if(object?.kind!==input.kind)return {status:"SURFACE_NOT_OBSERVED"};
      const protectedView=()=>page.locator(credentialSelector).count();
      let navigated=false;
      const onNavigate=frame=>{if(page.mainFrame()===frame)navigated=true;};
      page.on("framenavigated",onNavigate);
      try{
        if(await protectedView())return {status:"FORBIDDEN"};
        if(navigated)return {status:"SURFACE_NOT_OBSERVED"};
        const result=await readVisibleObject(object,input);
        if(await protectedView())return {status:"FORBIDDEN"};
        if(navigated||JSON.stringify(scope())!==JSON.stringify(shown))return {status:"SURFACE_NOT_OBSERVED"};
        if(result.status==="OK"&&(result.data?.id!==object.id||(object.kind==="alert"&&result.data?.index!==object.index)))
          return {status:"SURFACE_NOT_OBSERVED"};
        return result;
      }finally{page.off("framenavigated",onNavigate);}
    },reservation);
  }
  function observe(input,reservation=null){
    if(!validObserve(input))return invalid();
    return run(async()=>location()?semantics.snapshot(input,scope):{status:"SURFACE_NOT_OBSERVED"},reservation);
  }
  function navigate(parameters,reservation=null){
    const path=navigationTarget(parameters);
    if(!path)return invalid();
    return run(()=>followTarget(parameters,path,reservation),reservation);
  }
  async function followTarget(parameters,path,reservation){
    const response=await page.goto(origin+path,{waitUntil:"domcontentloaded",timeout:budget(15000,reservation)});
    if([401,403].includes(response?.status()))return {status:"FORBIDDEN"};
    if(response&&response.status()>=500)return {status:"UPSTREAM_ERROR"};
    if(response?.ok()!==true||!targetIsCurrent(parameters))return {status:"SURFACE_NOT_OBSERVED"};
    return {status:"OK",data:scope()};
  }
  const objectTool=typeof readVisibleObject==="function"?{inspect_object:inspectObject}:{};
  const batchOperations=Object.freeze({navigate,ready,act_ref:actRef,observe,capture,...objectTool});
  async function batch(input){
    if(!exact(input,["steps"])||!Array.isArray(input.steps)||input.steps.length<1||input.steps.length>batchMaxSteps||
       !input.steps.every(step=>exact(step,["op","args",...(Object.hasOwn(step??{},"expect")?["expect"]:[])])&&
         typeof step.op==="string"&&Object.hasOwn(batchOperations,step.op)&&batchValidators[step.op](step.args)&&
         (!Object.hasOwn(step,"expect")||navigationTarget(step.expect))))
      return invalid();
    if(busy||batchReservation)return {status:"BROWSER_BUSY"};
    const reservation={expires:performance.now()+batchDeadlineMs,expect:null,generation:clientGeneration};
    batchReservation=reservation;
    const results=[];
    try{
      for(const step of input.steps){
        reservation.expect=step.expect??null;
        const result=await batchOperations[step.op](step.args,reservation);
        if(result.status==="AUTH_REQUIRED")return result;
        results.push({op:step.op,...result});
        const reason=result.status!=="OK"?result.status:step.op==="ready"&&result.data.state!=="READY"?result.data.state:null;
        if(reason)return {status:"OK",data:{complete:false,stopped_at:results.length-1,stop_reason:reason,results}};
      }
      return {status:"OK",data:{complete:true,results}};
    }finally{batchReservation=null;}
  }
  return Object.freeze({
    capture,preview,act_ref:actRef,ready,observe,navigate,batch,clearClientState,...objectTool,
    inspect_ref:input=>{
      if(!exact(input,["revision","ref"])||!opaque(input.revision)||!opaque(input.ref))
        return Promise.resolve({status:"INVALID_INPUT"});
      return run(async()=>location()?semantics.resolve(input,scope):{status:"SURFACE_NOT_OBSERVED"});
    },
    snapshot:(parameters=null)=>parameters!==null?Promise.resolve({status:"INVALID_INPUT"}):run(async()=>{
      const shown=scope(),surface=shown?.surface;
      if(!surface)return {status:"SURFACE_NOT_OBSERVED"};
      const available=[];
      for(const [id,control] of Object.entries(controls)){
        if(!control.surfaces.includes(surface))continue;
        const locator=control.locator(page);
        if(await locator.count()===1&&await locator.isVisible())available.push(id);
      }
      if(JSON.stringify(scope())!==JSON.stringify(shown))return {status:"SURFACE_NOT_OBSERVED"};
      return {status:"OK",data:{...shown,controls:available}};
    }),
    click:input=>action(input,[],({control})=>control!=="content_search",locator=>locator.click({timeout})),
    select:input=>action(input,[],({control})=>["analysis","timeline"].includes(control),locator=>locator.click({timeout})),
    hover:input=>action(input,[],()=>true,locator=>locator.hover({timeout})),
    wait:input=>action(input,[],()=>true,locator=>locator.waitFor({state:"visible",timeout})),
    fill:input=>action(input,["text"],({control,text:value})=>controls[control].editable===true&&text(value),
      (locator,input)=>locator.fill(input.text,{timeout})),
    search:input=>action(input,["text"],({control,text:value})=>control==="content_search"&&text(value)&&!!value.trim(),
      async(locator,input)=>{await locator.fill(input.text,{timeout});await locator.press("Enter",{timeout});}),
    keypress:input=>action(input,["key"],({control,key})=>key==="Escape"||(control==="content_search"&&key==="Enter"),
      (locator,input)=>locator.press(input.key,{timeout})),
    scroll:input=>{
      if(!exact(input,["pixels"])||!Number.isSafeInteger(input.pixels)||input.pixels===0||Math.abs(input.pixels)>2000)
        return Promise.resolve({status:"INVALID_INPUT"});
      const {pixels}=input;
      return run(async()=>{
        const surface=location();
        if(!surface)return {status:"SURFACE_NOT_OBSERVED"};
        await page.mouse.wheel(0,pixels);
        return location()===surface?{status:"OK",data:{surface}}:{status:"SURFACE_NOT_OBSERVED"};
      });
    }
  });
}
