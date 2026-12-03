import {createSemanticObserver} from "./playwright_semantics.mjs";
import {renderOriginalPng,validCapture} from "./playwright_capture.mjs";
const exact=(value,fields)=>value&&Object.getPrototypeOf(value)===Object.prototype&&
  Reflect.ownKeys(value).length===fields.length&&fields.every(key=>Object.hasOwn(value,key));
const text=value=>typeof value==="string"&&value.length<=256&&!/[\x00-\x1f\x7f-\x9f]/u.test(value);
const opaque=value=>typeof value==="string"&&/^[a-f0-9-]{36}$/u.test(value);
// Generic Browser Core actions on any observed same-origin page. Nothing here names a product page, route or label:
// the target is a current document-bound reference, the action uses native Playwright actionability, and the effect it
// can cause is judged by the request boundary (effect gate / adapter policy), never by the control's label.
const genericRefActions=new Set(["click","check","choose","press","fill","select","wait","open"]);
const pressKeys=new Set(["Enter","Escape","Tab","ArrowDown","ArrowUp","ArrowLeft","ArrowRight","Space","Backspace","Delete","Home","End","PageDown","PageUp"]);
const witnessRoles=new Set(["heading","tab","region","status","columnheader","rowheader","cell","button","link","textbox","searchbox","checkbox","radio","switch","combobox","listitem","row","menuitem","option","alert","navigation","main","table"]);
const credentialSelector='iframe, frameset, input[type="password"], input[autocomplete*="password"], input[autocomplete="one-time-code"]';
const timeout=5000;
const batchMaxSteps=4,batchDeadlineMs=30000;
const actionFields={fill:["text"],choose:["text"],press:["key"],check:["checked"]};
const validAction=input=>typeof input?.kind==="string"&&genericRefActions.has(input.kind)&&
  exact(input,["kind","revision","ref",...(actionFields[input.kind]??[])])&&
  opaque(input.revision)&&opaque(input.ref)&&((input.kind!=="fill"&&input.kind!=="choose")||text(input.text))&&
  (input.kind!=="press"||pressKeys.has(input.key))&&(input.kind!=="check"||typeof input.checked==="boolean");
// A same-origin page that is not a reviewed product surface. `path` is optional and only names the current document.
const pagePath=/^\/[^\s#\\]{0,512}$/u;
const pageTarget=input=>input&&Object.getPrototypeOf(input)===Object.prototype&&input.surface==="page"&&
  (exact(input,["surface"])||(exact(input,["surface","path"])&&typeof input.path==="string"&&pagePath.test(input.path)&&!input.path.startsWith("//")));
const validObserve=input=>exact(input,["view",...(Object.hasOwn(input??{},"since")?["since"]:[])])&&
  ["compact","interactive"].includes(input.view)&&(!Object.hasOwn(input,"since")||opaque(input.since));
const validReady=(input,isTarget)=>exact(input,["target","witnesses","wait_ms"])&&isTarget(input.target)&&
  Number.isInteger(input.wait_ms)&&input.wait_ms>=0&&input.wait_ms<=timeout&&
  Array.isArray(input.witnesses)&&input.witnesses.length>=1&&input.witnesses.length<=3&&
  input.witnesses.every(witness=>exact(witness,["role","name",...(Object.hasOwn(witness??{},"selected")?["selected"]:[])])&&
    witnessRoles.has(witness.role)&&text(witness.name)&&!!witness.name.trim()&&
    (!Object.hasOwn(witness,"selected")||(witness.role==="tab"&&typeof witness.selected==="boolean")));
const invalid=()=>Promise.resolve({status:"INVALID_INPUT"});

export function createBrowserNavigation(page,origin,verify,{captureAllowed=()=>false,artifacts=null,deviceScaleFactor=1,readVisibleObject=null,effectGate=null,product=null,approvedPage=()=>false}={}){
  if(!product&&!effectGate)throw Error("Generic browser effect gate required");
  const controls=product?.controls??{};
  const genericPath=input=>pageTarget(input)&&typeof input.path==="string"&&(!product||approvedPage(input.path))?input.path:null;
  const navigationTarget=input=>product?.navigationTarget(input)??genericPath(input);
  const isTarget=input=>!!navigationTarget(input)||pageTarget(input)&&(!product||input.path===undefined);
  const validBrowserCapture=input=>validCapture(input)&&(input.kind!=="element"||
    (Object.hasOwn(input,"control")?Object.hasOwn(controls,input.control):opaque(input.revision)&&opaque(input.ref)));
  const batchValidators={navigate:navigationTarget,ready:input=>validReady(input,isTarget),act_ref:validAction,
    observe:validObserve,capture:validBrowserCapture,inspect_object:product?.validObject};
  if(![1,2].includes(deviceScaleFactor))throw Error("Unsupported browser device scale factor");
  let busy=false,batchReservation=null,clientGeneration=0;
  const semantics=createSemanticObserver(page);
  function clearClientState(){
    clientGeneration++;
    semantics.invalidate();
  }
  // The generic core observes same-origin pages. A product may require a reviewed surface before exposing data.
  function scope(){
    const url=new URL(page.url());
    if(url.origin!==origin)return null;
    const described=product?.describeSurface(url);
    if(described)return described;
    return !product||approvedPage(url.pathname+url.search)?{surface:"page"}:null;
  }
  const location=()=>scope()?.surface??null;
  function targetIsCurrent(target){
    const shown=scope();
    if(shown?.surface!==target.surface)return false;
    if(target.surface==="page"){
      if(target.path===undefined)return true;
      const current=new URL(page.url());
      return current.pathname+current.search===target.path;
    }
    return product?.matchesTarget(shown,target)===true;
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
  // In-flight browser requests, to know when an interaction has settled.
  const inflight=new Set();
  if(typeof page.on==="function"){
    page.on("request",request=>{inflight.add(request);});
    for(const event of ["requestfinished","requestfailed"])page.on(event,request=>{inflight.delete(request);});
  }
  async function settleNetwork(limitMs){
    const end=performance.now()+limitMs;
    let quiet=0;
    while(performance.now()<end){
      quiet=inflight.size===0?quiet+50:0;
      if(quiet>=300)return true;
      await new Promise(resolve=>setTimeout(resolve,50));
    }
    return false;
  }
  const clickable=new Set(["button","link","tab","menuitem","checkbox","radio","switch","option","combobox","listbox","slider"]);
  const fillable=new Set(["textbox","searchbox","spinbutton","combobox"]);
  const togglable=new Set(["checkbox","switch","radio"]);
  // Run one interaction inside an effect lease and report what the request boundary refused during it.
  async function leased(operation,describe){
    effectGate?.drainBlocked?.();
    const release=effectGate?.arm?.()??(()=>{});
    let outcome;
    try{
      outcome=await operation();
      await settleNetwork(3000);
    }finally{release();}
    const blocked=(effectGate?.drainBlocked?.()??[]).filter(item=>item.armed).slice(0,8)
      .map(({id,method,path,class:kind,destination})=>({id,method,path,class:kind,destination}));
    return blocked.length?{status:"EFFECT_BLOCKED",data:{...describe,blocked}}:outcome;
  }
  async function genericAct(input,data,element,stillCurrent,actionTimeout,reservation){
    const role=data.role,kind=input.kind;
    const applicable=kind==="click"?clickable.has(role):kind==="fill"?fillable.has(role):kind==="check"?togglable.has(role):
      kind==="choose"?role==="combobox":kind==="press"?clickable.has(role)||fillable.has(role):kind==="select"?["tab","option","menuitem"].includes(role):false;
    if(!applicable)return {status:"EFFECT_NOT_REVIEWED"};
    if(!data.enabled||!await element.isEnabled())return {status:"CONTROL_NOT_READY"};
    if(!await stillCurrent())return {status:"STALE_REFERENCE"};
    if(reservation&&performance.now()>=reservation.expires)return {status:"DEADLINE_REACHED"};
    const shown={surface:data.surface,...(data.object?{object:data.object}:{}),ref:data.ref};
    let navigated=false;
    const onNavigate=frame=>{if(frame===page.mainFrame())navigated=true;};
    page.on?.("framenavigated",onNavigate);
    try{
      const result=await leased(async()=>{
        try{
          if(kind==="click"||kind==="select")await element.click({timeout:actionTimeout()});
          else if(kind==="fill"){
            if(!await element.isEditable())return {status:"CONTROL_NOT_READY"};
            await element.fill(input.text,{timeout:actionTimeout()});
            if(await element.inputValue({timeout:actionTimeout()})!==input.text)return {status:"OUTCOME_UNVERIFIED"};
          }else if(kind==="check"){
            await element.setChecked(input.checked,{timeout:actionTimeout()});
            if(await element.isChecked()!==input.checked)return {status:"OUTCOME_UNVERIFIED"};
          }else if(kind==="choose"){
            const chosen=await element.selectOption({label:input.text},{timeout:actionTimeout()});
            if(chosen.length!==1)return {status:"OUTCOME_UNVERIFIED"};
          }else if(kind==="press")await element.press(input.key==="Space"?" ":input.key,{timeout:actionTimeout()});
          if(kind==="select"&&!navigated&&await element.getAttribute("aria-selected")!=="true")return {status:"OUTCOME_UNVERIFIED"};
          return {status:"OK",data:{...shown,outcome:kind==="click"||kind==="press"?"DISPATCHED":kind==="fill"?"VALUE_CONFIRMED":
            kind==="check"?"STATE_CONFIRMED":kind==="choose"?"OPTION_CONFIRMED":"SELECTED",
            ...(navigated?{document_changed:true}:{})}};
        }catch{return {status:"OUTCOME_UNVERIFIED"};}
      },shown);
      return result;
    }finally{page.off?.("framenavigated",onNavigate);}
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
        const target=link&&product?.reviewedLink(link.href,link.resolved,page.url(),origin);
        if(!target&&link){
          // Generic page: follow the observed same-origin link target as an explicit navigation inside an effect lease.
          let destination;
          try{destination=new URL(link.resolved);}catch{return {status:"EFFECT_NOT_REVIEWED"};}
          if(destination.origin!==origin||destination.username||destination.password||destination.hash||
             (product&&!approvedPage(destination.pathname+destination.search)))return {status:"EFFECT_NOT_REVIEWED"};
          if(!matchesLink(link.href))return {status:"STALE_REFERENCE"};
          if(!await stillCurrent())return {status:"STALE_REFERENCE"};
          if(reservation&&performance.now()>=reservation.expires)return {status:"DEADLINE_REACHED"};
          const origin_url=page.url();
          const opened=await leased(async()=>{
            try{
              const response=await page.goto(destination.href,{waitUntil:"domcontentloaded",timeout:budget(15000,reservation)});
              if([401,403].includes(response?.status()))return {status:"FORBIDDEN"};
              if(response&&response.status()>=500)return {status:"UPSTREAM_ERROR"};
              return scope()?{status:"OK",data:{...scope(),outcome:"OPENED"}}:{status:"SURFACE_NOT_OBSERVED"};
            }catch{return {status:"UPSTREAM_ERROR"};}
          },{surface:data.surface});
          // A refused or failed navigation must not strand the assistant on an empty error document: return to the
          // page it was working on (the history entry is the one the lease started from).
          if(opened.status!=="OK"&&page.url()!==origin_url){
            try{await page.goBack({waitUntil:"domcontentloaded",timeout:budget(8000,reservation)});}catch{}
          }
          return opened;
        }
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
      for(const id of product?.reviewedRefActions[input.kind]??[]){
        const control=controls[id];
        if(!control.surfaces.includes(data.surface))continue;
        const reviewed=control.locator(page);
        if(await matchesReviewed(element,reviewed,actionTimeout())){matched=reviewed;break;}
      }
      // Reviewed product surfaces keep their reviewed-control rule; only a generic page may use generic interaction.
      if(!matched){
        const current=new URL(page.url());
        return !product||approvedPage(current.pathname+current.search)?
          genericAct(input,data,element,stillCurrent,actionTimeout,reservation):{status:"EFFECT_NOT_REVIEWED"};
      }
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
    if(!validReady(input,isTarget))return invalid();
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
    const output=await captureSurface(control,reservation,options=>{
      if(!Object.hasOwn(input,"ref"))return renderOriginalPng(page,input,options);
      return semantics.resolve(input,scope,async({element,stillCurrent})=>{
        const sameTarget=async()=>await options.stillCurrent()&&await stillCurrent();
        const captured=await renderOriginalPng(page,input,{...options,element,stillCurrent:sameTarget});
        return await sameTarget()?captured:{status:"STALE_REFERENCE"};
      });
    });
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
    if(!product?.validObject(input))return invalid();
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
        if(result.status==="OK"&&!product.matchesReadback(object,result.data))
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
  const objectTool=product&&typeof readVisibleObject==="function"?{inspect_object:inspectObject}:{};
  const batchOperations=Object.freeze({navigate,ready,act_ref:actRef,observe,capture,...objectTool});
  async function batch(input){
    if(!exact(input,["steps"])||!Array.isArray(input.steps)||input.steps.length<1||input.steps.length>batchMaxSteps||
       !input.steps.every(step=>exact(step,["op","args",...(Object.hasOwn(step??{},"expect")?["expect"]:[])])&&
         typeof step.op==="string"&&Object.hasOwn(batchOperations,step.op)&&batchValidators[step.op](step.args)&&
         (!Object.hasOwn(step,"expect")||isTarget(step.expect))))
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
      // The reviewed control catalog describes reviewed surfaces only; generic pages are observed through observe.
      if(!surface||surface==="page")return {status:"SURFACE_NOT_OBSERVED"};
      const available=[];
      for(const [id,control] of Object.entries(controls)){
        if(!control.surfaces.includes(surface))continue;
        const locator=control.locator(page);
        if(await locator.count()===1&&await locator.isVisible())available.push(id);
      }
      if(JSON.stringify(scope())!==JSON.stringify(shown))return {status:"SURFACE_NOT_OBSERVED"};
      return {status:"OK",data:{...shown,controls:available}};
    }),
    click:input=>action(input,[],({control})=>!controls[control].editable,locator=>locator.click({timeout})),
    select:input=>action(input,[],({control})=>controls[control].selectable,locator=>locator.click({timeout})),
    hover:input=>action(input,[],()=>true,locator=>locator.hover({timeout})),
    wait:input=>action(input,[],()=>true,locator=>locator.waitFor({state:"visible",timeout})),
    fill:input=>action(input,["text"],({control,text:value})=>controls[control].editable===true&&text(value),
      (locator,input)=>locator.fill(input.text,{timeout})),
    search:input=>action(input,["text"],({control,text:value})=>controls[control].searchable&&text(value)&&!!value.trim(),
      async(locator,input)=>{await locator.fill(input.text,{timeout});await locator.press("Enter",{timeout});}),
    keypress:input=>action(input,["key"],({control,key})=>key==="Escape"||(controls[control].searchable&&key==="Enter"),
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
