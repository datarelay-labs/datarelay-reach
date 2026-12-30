import {pruneState} from "./session_state.mjs";

const maxCookies=200,maxItems=500,maxValueBytes=1024*1024;

// `dropped` counts what belongs to the application and did not fit: a sign-in that is kept without it may not work again, and
// whoever keeps it has to know. What belongs to another site is left out on purpose and is not counted.
export function prepareRestore(state,siteMatcher,origin){
 const saved=pruneState(state);
 const {port}=new URL(origin);
 const cookies=[],dropped={cookies:0,items:0};
 for(const cookie of saved.cookies){
  const {name,value,domain,path,expires,httpOnly,secure,sameSite,partitionKey}=cookie;
  const host=typeof domain==="string"?domain.replace(/^\./u,""):"";
  if(!/^(?:[a-z0-9.-]+|\[[0-9a-f:.]+\])$/iu.test(host))continue;
  // Cookies have no port. Check the domain in the approved application's HTTPS scope.
  if(!siteMatcher.contains("https://"+host+(port?":"+port:"")+"/"))continue;
  if(cookies.length===maxCookies){dropped.cookies++;continue;}
  cookies.push({name,value,domain,path,expires,httpOnly,secure,sameSite,
   ...(partitionKey===undefined?{}:{partitionKey})});
 }
 const items=[];
 let valueBytes=0;
 for(const entry of saved.origins){
  if(typeof entry?.origin!=="string"||!siteMatcher.contains(entry.origin)||!Array.isArray(entry.localStorage))continue;
  if(new URL(entry.origin).origin!==entry.origin)continue;
  for(const item of entry.localStorage){
   if(typeof item?.name!=="string"||typeof item.value!=="string")continue;
   const bytes=Buffer.byteLength(item.value);
   if(items.length===maxItems||valueBytes+bytes>maxValueBytes){dropped.items++;continue;}
   valueBytes+=bytes;
   items.push({origin:entry.origin,name:item.name,value:item.value});
  }
 }
 return {cookies,items,dropped};
}
