import {test} from "node:test";
import assert from "node:assert/strict";
import {folded,rosterAnswer,rosterInput,rosterOperation} from "./tenant_roster.mjs";
import {createRegisteredNativeReads} from "./registered_native_reads.mjs";

const read=(...names)=>({role:"root",source:"native_roster",observed_at:1000,items:names.map((cust_name,i)=>({cust_id:"id-"+i,cust_name}))});
const lookup=(name,...names)=>rosterAnswer(rosterInput({view:"lookup",name}),read(...names));

test("a name means one tenant, whatever its case, spaces and the way its letters are composed",()=>{
 for(const name of ["North Lab","north lab","  NORTH   LAB ","North Lab"])
  assert.deepEqual([lookup(name,"South","North Lab").match,lookup(name,"South","North Lab").tenants],["MATCHED",[{tenant_id:"id-1",name:"North Lab"}]]);
 assert.equal(lookup("Cafe\u0301","Caf\u00e9").match,"MATCHED");
 assert.equal(folded(" A  b "),"a b");
});
test("several tenants of one name are all given and none is chosen, unless one is written exactly so",()=>{
 const twice=lookup("lab","Lab","LAB");
 assert.deepEqual([twice.match,twice.matched,twice.tenants.length],["AMBIGUOUS",2,2]);
 assert.deepEqual(lookup("LAB","Lab","LAB").tenants,[{tenant_id:"id-1",name:"LAB"}]);
 assert.equal(lookup("Lab","Lab","Lab").match,"AMBIGUOUS");
});
test("an unknown name is not found, with near names of this account's own list and nothing else",()=>{
 const none=lookup("Nroth Lab","North Lab","Elsewhere");
 assert.deepEqual([none.match,none.tenants,none.near],["NOT_FOUND",[],[{tenant_id:"id-0",name:"North Lab"}]]);
 assert.deepEqual(lookup("Quite another","North Lab").near,[]);
 assert.ok(!JSON.stringify(lookup("Hidden","North Lab")).includes("Hidden"));
});
test("a long list is given in pages that hold every tenant once",()=>{
 const all=read(...Array.from({length:5000},(_,i)=>"Tenant "+String(i).padStart(4,"0"))),seen=new Set();
 let offset=0,revision=null;
 while(offset!==null){
  const page=rosterAnswer(rosterInput({view:"list",offset,limit:100}),all);
  assert.equal(page.total,5000);revision??=page.revision;assert.equal(page.revision,revision);
  for(const {tenant_id} of page.tenants){assert.ok(!seen.has(tenant_id));seen.add(tenant_id);}
  offset=page.next_offset;
 }
 assert.equal(seen.size,5000);
});
test("what is no question is refused",()=>{
 for(const p of [null,{},{view:"list"},{view:"list",offset:0,limit:101},{view:"list",offset:-1,limit:1},{view:"lookup",name:" "},{view:"lookup",name:"a\u0000"},
  {view:"lookup",name:"x".repeat(257)},{view:"lookup",name:"a",tenant:"b"},{view:"id",tenant_id:"a/b"},{view:"other"}])assert.equal(rosterInput(p),null);
});

test("the roster is asked of the DP under the signed-in account, each time, and never past a changed sign-in",async()=>{
 const origin="https://aio.isoc.ooo",page={url:()=>origin,evaluate:(fn,args)=>fn(args)};
 let phase="VERIFYING",user={name:"fixture",user_id:"fixture-id",user_role:"root",org_id:"org-a"},code=200,asked=0;
 let rows=Array.from({length:5000},(_,i)=>({cust_id:"tenant-"+i,cust_name:"Customer with a long name number "+i}));
 const carrier=createRegisteredNativeReads({origin,account:"fixture",phase:()=>phase,epoch:()=>1,isPage:p=>p===page});
 const before=[globalThis.fetch,globalThis.location];
 globalThis.location={origin};
 globalThis.fetch=async(url,options)=>{
  assert.equal(options.method,"GET");
  if(url==="/auth/build_hash")return Response.json({data:"1d34e22e"});
  if(url==="/auth/is_authenticated")return Response.json({isAuthenticated:true});
  if(url==="/auth/getcurrentuser")return Response.json({data:user});
  assert.equal(url,"/api/tenants?fields=cust_name,cust_id");asked++;
  return code===200?Response.json({data:rows}):new Response("",{status:code});
 };
 const run=parameters=>carrier.execute(page,{operation:rosterOperation,parameters});
 try{
  assert.equal(await carrier.attach(page),true);phase="AI";
  const first=await run({view:"lookup",name:"customer with a long name number 4999"});
  assert.equal(first.status,"OK",JSON.stringify(first));
  assert.deepEqual(first.data.tenants,[{tenant_id:"tenant-4999",name:"Customer with a long name number 4999"}]);
  // A renamed tenant is known by its new name at once.
  rows[4999].cust_name="Renamed";
  assert.equal((await run({view:"lookup",name:"Customer with a long name number 4999"})).data.match,"NOT_FOUND");
  assert.equal((await run({view:"id",tenant_id:"tenant-4999"})).data.tenants[0].name,"Renamed");
  assert.ok(asked>=3);
  // The tenant check reads the same long list.
  assert.equal((await carrier.execute(page,{operation:"internal.work.tenant.verify",parameters:{selected_tenant_id:"tenant-4999"}})).status,"OK");
  // By name: the tenant that has the name now, and no other, whatever an earlier look said.
  const check=(selected_tenant_id,tenant_name)=>carrier.execute(page,{operation:"internal.work.tenant.verify",parameters:{selected_tenant_id,tenant_name}});
  assert.equal((await check("tenant-4999","Renamed")).status,"OK");
  rows[4999].cust_name="Customer again";rows[4998].cust_name="Renamed";
  assert.equal((await check("tenant-4999","Renamed")).status,"REVISION_CHANGED");
  assert.equal((await check("tenant-4998","Renamed")).status,"OK");
  rows[4999].cust_name="Renamed";
  assert.equal((await check("tenant-4998","Renamed")).status,"REVISION_CHANGED","two have it now");
  assert.equal((await check("tenant-gone","Renamed")).status,"NOT_OBSERVED");
  assert.equal((await check("tenant-4998","")).status,"INVALID_INPUT");
  code=403;assert.equal((await run({view:"list",offset:0,limit:10})).status,"FORBIDDEN");
  code=401;assert.equal((await run({view:"list",offset:0,limit:10})).status,"AUTH_REQUIRED");
  code=200;
 }finally{[globalThis.fetch,globalThis.location]=before;}
});
test("an account of one tenant is told of its own tenant only",async()=>{
 const origin="https://aio.isoc.ooo",page={url:()=>origin,evaluate:(fn,args)=>fn(args)};let phase="VERIFYING";
 const carrier=createRegisteredNativeReads({origin,account:"fixture",phase:()=>phase,epoch:()=>1,isPage:p=>p===page});
 const before=[globalThis.fetch,globalThis.location];
 globalThis.location={origin};
 globalThis.fetch=async url=>Response.json(url==="/auth/build_hash"?{data:"1d34e22e"}:url==="/auth/is_authenticated"?{isAuthenticated:true}:
  url==="/auth/getcurrentuser"?{data:{name:"fixture",user_id:"fixture-id",user_role:"tenant",cust_id:"mine",org_id:"org-a"}}:
  {data:[{cust_id:"mine",cust_name:"Mine"},{cust_id:"other",cust_name:"Other"}]});
 try{
  assert.equal(await carrier.attach(page),true);phase="AI";
  const run=parameters=>carrier.execute(page,{operation:rosterOperation,parameters});
  assert.deepEqual((await run({view:"list",offset:0,limit:10})).data.tenants,[{tenant_id:"mine",name:"Mine"}]);
  const other=await run({view:"lookup",name:"Other"});
  assert.deepEqual([other.data.match,other.data.near,other.data.total],["NOT_FOUND",[],1]);
 }finally{[globalThis.fetch,globalThis.location]=before;}
});
