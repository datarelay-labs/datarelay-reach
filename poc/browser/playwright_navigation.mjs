// Product routes reviewed against the deployed DP reference. Only fixed same
// origin addresses are constructed here. The relay separately checks effects.
const surfaces=Object.freeze({
 dashboard:"/home",
 alerts:"/alerts",
 cases:"/cases",
 panoramic:"/investigate/panoramic/suspect_private",
 threat_hunting:"/investigate/threat-hunting"
});
const controls=Object.freeze([
 {id:"search",role:"button",name:"Search"},
 {id:"analysis",role:"tab",name:"Analysis"},
 {id:"timeline",role:"tab",name:"Timeline"}
]);
const byPath=new Map(Object.entries(surfaces).map(([surface,path])=>[path,surface]));

export function createBrowserNavigation(page,origin,verify){
  let busy=false;
  function location(){
    const url=new URL(page.url());
    return url.origin===origin?byPath.get(url.pathname)??null:null;
  }
  async function run(action){
    if(busy)return {status:"BROWSER_BUSY"};
    busy=true;
    try{
      if((await verify()).authenticated!==true)return {status:"AUTH_REQUIRED"};
      const result=await action();
      return (await verify()).authenticated===true?result:{status:"AUTH_REQUIRED"};
    }catch{
      return (await verify()).authenticated===true?{status:"BROWSER_UNAVAILABLE"}:{status:"AUTH_REQUIRED"};
    }finally{busy=false;}
  }
  return Object.freeze({
    navigate:parameters=>{
      if(!parameters||Object.getPrototypeOf(parameters)!==Object.prototype||
         Reflect.ownKeys(parameters).length!==1||!Object.hasOwn(parameters,"surface")||
         typeof parameters.surface!=="string"||!Object.hasOwn(surfaces,parameters.surface))
        return Promise.resolve({status:"INVALID_INPUT"});
      const {surface}=parameters;
      return run(async()=>{
        const response=await page.goto(origin+surfaces[surface],{waitUntil:"domcontentloaded",timeout:15000});
        if([401,403].includes(response?.status()))return {status:"FORBIDDEN"};
        if(response?.ok()!==true||location()!==surface)return {status:"SURFACE_NOT_OBSERVED"};
        return {status:"OK",data:{surface}};
      });
    },
    snapshot:(parameters=null)=>parameters!==null?Promise.resolve({status:"INVALID_INPUT"}):run(async()=>{
      const surface=location();
      if(!surface)return {status:"SURFACE_NOT_OBSERVED"};
      const available=[];
      for(const control of controls){
        const locator=page.getByRole(control.role,{name:control.name,exact:true});
        if(await locator.count()===1&&await locator.isVisible())available.push(control.id);
      }
      if(location()!==surface)return {status:"SURFACE_NOT_OBSERVED"};
      return {status:"OK",data:{surface,controls:available}};
    })
  });
}
