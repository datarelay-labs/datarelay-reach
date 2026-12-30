import {test} from "node:test";
import assert from "node:assert/strict";
import {createNativeLifecycle} from "./native_lifecycle.mjs";
test("native closure invalidates synchronously before delayed cleanup; rejects late proof",async()=>{
 let release,complete,notified=0,disposals=0,reads=0;
 const l=createNativeLifecycle({cleanup:()=>{disposals++;return new Promise(r=>release=r);},onClosed:()=>notified++});
 const p=l.wrapProof({status:()=>{reads++;return new Promise(r=>complete=r);},compareVisibleIdentifier:async()=>({authenticated:true,current_user_read:true})});
 const pending=p.status();assert.equal(reads,1);
 const a=l.nativeClosed(),b=l.nativeClosed();assert.equal(a,b);assert.equal(notified,1);assert.equal(l.closing(),true);
 assert.deepEqual(await p.status(),{authenticated:false,binding_invalid:true});assert.equal(reads,1);
 complete({authenticated:true,current_user_read:true});assert.deepEqual(await pending,{authenticated:false,binding_invalid:true});
 assert.equal(disposals,1);release();await a;assert.equal(l.dispose(),a);
});
test("cleanup rejection is retained and never retried; explicit dispose does not notify native closure",async()=>{
 let notified=0,calls=0;const l=createNativeLifecycle({cleanup:async()=>{calls++;throw Error("fixture failure");},onClosed:()=>notified++});
 const a=l.dispose();await assert.rejects(a);assert.equal(l.dispose(),a);assert.equal(calls,1);assert.equal(notified,0);
 await assert.rejects(l.nativeClosed());assert.equal(notified,1);assert.equal(calls,1);
});


test("trusted candidate result cannot escape a closing native binding",async()=>{
 let release;const l=createNativeLifecycle({cleanup:async()=>{}});
 const p=l.wrapProof({status:async()=>({authenticated:true}),compareVisibleIdentifier:async()=>({authenticated:true}),inspectSystemCandidate:async()=>new Promise(r=>release=r)});
 const pending=p.inspectSystemCandidate("system.info");await l.dispose();release({status:"OK",data:{is_dark_site:false}});assert.deepEqual(await pending,{status:"AUTH_REQUIRED"});assert.deepEqual(await p.inspectSystemCandidate("system.info"),{status:"AUTH_REQUIRED"});
});

test("tenant candidate is discarded when native binding closes",async()=>{
 let release;const l=createNativeLifecycle({cleanup:async()=>{}});
 const p=l.wrapProof({status:async()=>({authenticated:true}),compareVisibleIdentifier:async()=>({authenticated:true}),inspectTenantCandidate:async()=>new Promise(r=>release=r)});
 const pending=p.inspectTenantCandidate();await l.dispose();release({status:"OK",data:{items:[],completeness:"unverified"}});
 assert.deepEqual(await pending,{status:"AUTH_REQUIRED"});assert.deepEqual(await p.inspectTenantCandidate(),{status:"AUTH_REQUIRED"});
});

test("inventory results cannot escape native shutdown",async()=>{
 let release;const l=createNativeLifecycle({cleanup:async()=>{}});
 const p=l.wrapProof({status:async()=>({authenticated:true}),compareVisibleIdentifier:async()=>({authenticated:true}),inspectInventoryCandidate:async()=>new Promise(r=>release=r)});
 const pending=p.inspectInventoryCandidate("connector.list");await l.dispose();release({status:"OK",data:{items:[],completeness:"unverified"}});
 assert.deepEqual(await pending,{status:"AUTH_REQUIRED"});assert.deepEqual(await p.inspectInventoryCandidate("parser.list"),{status:"AUTH_REQUIRED"});
});

test("native closure suppresses a pending DHCP write result and denies new writes",async()=>{
 let finish,calls=0;
 const lifecycle=createNativeLifecycle({cleanup:async()=>{}});
 const proof=lifecycle.wrapProof({
   status:async()=>({authenticated:true}),compareVisibleIdentifier:async()=>({authenticated:true}),
   updateDhcpLeaseCandidate:()=>{calls++;return new Promise(resolve=>{finish=resolve;});}
 });
 const pending=proof.updateDhcpLeaseCandidate({expected:73,value:74});
 await lifecycle.dispose();
 finish({status:"OK",data:{val_num:74}});
 assert.deepEqual(await pending,{status:"OUTCOME_UNKNOWN"});
 assert.deepEqual(await proof.updateDhcpLeaseCandidate({expected:74,value:73}),{status:"AUTH_REQUIRED"});
 assert.equal(calls,1);
});

test("native closure reports a pending saved-query rename as uncertain",async()=>{
 let finish,calls=0;
 const lifecycle=createNativeLifecycle({cleanup:async()=>{}});
 const proof=lifecycle.wrapProof({
   status:async()=>({authenticated:true}),compareVisibleIdentifier:async()=>({authenticated:true}),
   renameSavedQueryCandidate:()=>{calls++;return new Promise(resolve=>{finish=resolve;});}
 });
 const request={id:"q1",expected:"Before",name:"After"};
 const pending=proof.renameSavedQueryCandidate(request);
 await lifecycle.dispose();
 finish({status:"OK",data:{id:"q1",name:"After"}});
 assert.deepEqual(await pending,{status:"OUTCOME_UNKNOWN"});
 assert.deepEqual(await proof.renameSavedQueryCandidate(request),{status:"AUTH_REQUIRED"});
 assert.equal(calls,1);
});

test("native closure reports a pending saved-query create as uncertain",async()=>{
 let finish,calls=0;
 const lifecycle=createNativeLifecycle({cleanup:async()=>{}});
 const proof=lifecycle.wrapProof({
   status:async()=>({authenticated:true}),compareVisibleIdentifier:async()=>({authenticated:true}),
   createSavedQueryCandidate:()=>{calls++;return new Promise(resolve=>{finish=resolve;});}
 });
 const input={name:"Fixture query",event_type:"fixture_event"};
 const pending=proof.createSavedQueryCandidate(input);
 await lifecycle.dispose();
 finish({status:"OK",data:{id:"q1",name:input.name}});
 assert.deepEqual(await pending,{status:"OUTCOME_UNKNOWN"});
 assert.deepEqual(await proof.createSavedQueryCandidate(input),{status:"AUTH_REQUIRED"});
 assert.equal(calls,1);
});

test("native closure suppresses pending dashboard creation",async()=>{
 let finish;
 const lifecycle=createNativeLifecycle({cleanup:async()=>{}});
 const proof=lifecycle.wrapProof({
   status:async()=>({authenticated:true}),compareVisibleIdentifier:async()=>({authenticated:true}),
   createDashboardCandidate:()=>new Promise(resolve=>{finish=resolve;})
 });
 const input={name:"Fixture dashboard"};
 const pending=proof.createDashboardCandidate(input);
 await lifecycle.dispose();
 finish({status:"OK",data:{id:"a".repeat(32),name:input.name}});
 assert.deepEqual(await pending,{status:"OUTCOME_UNKNOWN"});
 assert.deepEqual(await proof.createDashboardCandidate(input),{status:"AUTH_REQUIRED"});
});

test("lifecycle wraps configured sensor IDS writes without exposing disabled candidates",async()=>{
 let finish,calls=0;
 const lifecycle=createNativeLifecycle({cleanup:async()=>{}});
 const proof=lifecycle.wrapProof({
   status:async()=>({authenticated:true}),compareVisibleIdentifier:async()=>({authenticated:true}),
   updateSensorIdsNetworksCandidate:()=>{calls++;return new Promise(resolve=>{finish=resolve;});}
 });
 assert.equal(proof.activateConnectorCandidate,undefined);
 const pending=proof.updateSensorIdsNetworksCandidate({id:"profile-1"});
 await lifecycle.dispose();
 finish({status:"OK",data:{id:"profile-1"}});
 assert.deepEqual(await pending,{status:"OUTCOME_UNKNOWN"});
 assert.deepEqual(await proof.updateSensorIdsNetworksCandidate({id:"profile-1"}),{status:"AUTH_REQUIRED"});
 assert.equal(calls,1);
});
