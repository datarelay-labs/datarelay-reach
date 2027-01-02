// Which tenants the signed-in DP account sees, and which of them a name means. The roster is read from the DP for the one call and
// kept nowhere: what is answered is what this account may see at this moment, and a name nobody has is told without a hint that
// it may exist for somebody else.
import {createHash} from "node:crypto";

export const rosterOperation="internal.work.tenant.roster";
export const rosterPage=100;
const plain=value=>value!==null&&typeof value==="object"&&Object.getPrototypeOf(value)===Object.prototype;
const only=(value,keys)=>plain(value)&&Reflect.ownKeys(value).every(key=>keys.includes(key));
const shown=name=>typeof name==="string"&&name.length<=256&&!/[\x00-\x1f\x7f-\x9f]/u.test(name);

/** Two spellings of one name: composed letters, one space, no case. */
export const folded=name=>name.normalize("NFC").replace(/\s+/gu," ").trim().toLowerCase();

export function rosterInput(p){
 if(!plain(p))return null;
 if(p.view==="list")return only(p,["view","offset","limit"])&&Number.isSafeInteger(p.offset)&&p.offset>=0&&
  Number.isSafeInteger(p.limit)&&p.limit>=1&&p.limit<=rosterPage?{...p}:null;
 if(p.view==="lookup")return only(p,["view","name"])&&shown(p.name)&&folded(p.name)?{...p}:null;
 return p.view==="id"&&only(p,["view","tenant_id"])&&/^[A-Za-z0-9_-]{1,128}$/u.test(p.tenant_id)?{...p}:null;
}

/** How far two names are apart, no further than `most`. */
function apart(left,right,most){
 if(Math.abs(left.length-right.length)>most)return most+1;
 let line=Array.from({length:right.length+1},(_,i)=>i);
 for(let i=1;i<=left.length;i++){
  const next=[i];
  for(let j=1;j<=right.length;j++)next[j]=Math.min(line[j]+1,next[j-1]+1,line[j-1]+(left[i-1]===right[j-1]?0:1));
  if(Math.min(...next)>most)return most+1;
  line=next;
 }
 return line.at(-1);
}

export function rosterAnswer(input,{items,role,observed_at}){
 const tenants=items.map(({cust_id,cust_name})=>({tenant_id:cust_id,name:cust_name}))
  .sort((a,b)=>folded(a.name)<folded(b.name)?-1:folded(a.name)>folded(b.name)?1:a.tenant_id<b.tenant_id?-1:1);
 const about={role,source:"native_roster",observed_at,total:tenants.length,
  revision:createHash("sha256").update(JSON.stringify(tenants)).digest("hex")};
 if(input.view==="list"){
  const page=tenants.slice(input.offset,input.offset+input.limit),end=input.offset+page.length;
  return {...about,tenants:page,offset:input.offset,next_offset:end<tenants.length?end:null};
 }
 if(input.view==="id")return {...about,tenants:tenants.filter(tenant=>tenant.tenant_id===input.tenant_id)};
 const wanted=folded(input.name),alike=tenants.filter(tenant=>folded(tenant.name)===wanted);
 // Of several that differ in case or spaces only, the one that is written exactly so is meant.
 const exact=alike.filter(tenant=>tenant.name.normalize("NFC")===input.name.normalize("NFC"));
 const found=exact.length===1?exact:alike;
 if(found.length)return {...about,match:found.length===1?"MATCHED":"AMBIGUOUS",tenants:found.slice(0,rosterPage),matched:found.length};
 const most=Math.max(1,Math.floor(wanted.length/4));
 const near=tenants.map(tenant=>({tenant,far:folded(tenant.name).includes(wanted)||wanted.includes(folded(tenant.name))?0:
   apart(wanted.slice(0,64),folded(tenant.name).slice(0,64),most)}))
  .filter(({far})=>far<=most).sort((a,b)=>a.far-b.far).slice(0,5).map(({tenant})=>tenant);
 return {...about,match:"NOT_FOUND",tenants:[],near};
}
