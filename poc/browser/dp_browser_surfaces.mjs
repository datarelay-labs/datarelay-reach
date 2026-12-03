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
   .and(page.locator('input:is([type="text"],[type="search"],:not([type]))')),editable:true,searchable:true},
 search:{surfaces:["dashboard","alerts"],locator:page=>page.getByRole("button",{name:"Search",exact:true})},
 analysis:{surfaces:["cases","case_detail"],selectable:true,locator:page=>page.getByRole("tab",{name:"Analysis",exact:true})},
 timeline:{surfaces:["cases","case_detail"],selectable:true,locator:page=>page.getByRole("tab",{name:"Timeline",exact:true})}
});
const exact=(value,fields)=>value&&Object.getPrototypeOf(value)===Object.prototype&&
  Reflect.ownKeys(value).length===fields.length&&fields.every(key=>Object.hasOwn(value,key));
const reviewedRefActions=Object.freeze({select:["analysis","timeline"],fill:["content_search"],wait:[],open:[]});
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

export const dpBrowserSurfaces=Object.freeze({
 controls,reviewedRefActions,navigationTarget,describeSurface,reviewedLink,validObject,
 matchesTarget:(shown,target)=>["id","index","view"].every(key=>shown.object?.[key]===target[key]),
 matchesReadback:(object,row)=>row?.id===object.id&&(object.kind!=="alert"||row.index===object.index)
});
