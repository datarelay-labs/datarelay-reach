import {pruneState} from "./session_state.mjs";

const maxCookies=200,maxItems=500,maxValueBytes=1024*1024;

export function prepareRestore(state,siteMatcher,origin){
 const saved=pruneState(state);
 const {port}=new URL(origin);
 const cookies=[];
 for(const cookie of saved.cookies){
  if(cookies.length===maxCookies)break;
  const {name,value,domain,path,expires,httpOnly,secure,sameSite,partitionKey}=cookie;
  const host=typeof domain==="string"?domain.replace(/^\./u,""):"";
  if(!/^(?:[a-z0-9.-]+|\[[0-9a-f:.]+\])$/iu.test(host))continue;
  // Cookies have no port. Check the domain in the approved application's HTTPS scope.
  if(!siteMatcher.contains("https://"+host+(port?":"+port:"")+"/"))continue;
  cookies.push({name,value,domain,path,expires,httpOnly,secure,sameSite,
   ...(partitionKey===undefined?{}:{partitionKey})});
 }
 const items=[];
 let valueBytes=0;
 for(const entry of saved.origins){
  if(typeof entry?.origin!=="string"||!siteMatcher.contains(entry.origin)||!Array.isArray(entry.localStorage))continue;
  if(new URL(entry.origin).origin!==entry.origin)continue;
  for(const item of entry.localStorage){
   if(items.length===maxItems)return {cookies,items};
   if(typeof item?.name!=="string"||typeof item.value!=="string")continue;
   const bytes=Buffer.byteLength(item.value);
   if(valueBytes+bytes>maxValueBytes)continue;
   valueBytes+=bytes;
   items.push({origin:entry.origin,name:item.name,value:item.value});
  }
 }
 return {cookies,items};
}

export function restoreLocalStorage(items){
 try{
  if(self.origin!==location.origin)return;
  for(const {origin,name,value} of items){
   if(self.origin===origin&&localStorage.getItem(name)===null)localStorage.setItem(name,value);
  }
 }catch{}
}
