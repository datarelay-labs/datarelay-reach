import {test} from "node:test";
import assert from "node:assert/strict";
import {standing,withStanding} from "./standing.mjs";
const at=(before,after,rest={})=>({outcome_facts:{dispatched:true,url_before:before,url_after:after,document_changed:false,loading:false,...rest}});

test("a link that was pressed and a page that still loads are two things, and nobody is told to press again",()=>{
 const said=standing("act_ref",{status:"OK",data:at("https://a.invalid/cases","https://a.invalid/cases/7",{loading:true})});
 assert.deepEqual({...said,next:undefined},{command:"sent",address:"changed",document:"same",screen:"loading",data:"loading",next:undefined});
 assert.match(said.next,/browser_ready.*do not repeat the command.*may still fill/u);
});
test("an answer that is plain says nothing more",()=>{
 assert.equal(standing("act_ref",{status:"OK",data:at("https://a.invalid/","https://a.invalid/")}),null);
 assert.equal(standing("ready",{status:"OK",data:{state:"READY",reached_level:"app_data",pending:[]}}),null);
 const plain={status:"OK",data:{items:[]}};
 assert.equal(withStanding("observe",plain),plain);
 assert.equal(standing("act_ref",{status:"TARGET_NOT_FOUND",data:{reason:"x"}}),null,"a refusal has its own reason");
});
test("a command nobody can account for is looked for before it is done again, and one that did not leave says so",()=>{
 assert.deepEqual(standing("act_ref",{status:"OUTCOME_UNVERIFIED",data:{outcome_facts:{dispatched:"unknown"}}}),
  {command:"unknown",address:"unknown",document:"unknown",screen:"unknown",data:"unknown",next:"look at the page with browser_observe before you do it again: it may have been done"});
 assert.equal(standing("navigate",{status:"SURFACE_NOT_OBSERVED",data:{effect:"none"}}).command,"not_sent");
});
test("the page, its screen and its data are told apart while one waits",()=>{
 const waiting=(pending,reached_level,state="STILL_LOADING")=>standing("ready",{status:"OK",data:{state,reached_level,pending}});
 assert.deepEqual([waiting(["app_requests"],"rendering").screen,waiting(["app_requests"],"rendering").data],["ready","loading"]);
 assert.deepEqual([waiting(["document"],null).screen,waiting(["document"],null).data],["loading","loading"]);
 assert.deepEqual([waiting(["semantic_witness"],"app_data","PARTIAL").screen,waiting(["semantic_witness"],"app_data","PARTIAL").data],["ready","settled"]);
 const busy=standing("observe",{status:"STILL_LOADING",data:{reason:"page_busy"}});
 assert.equal(busy.screen,"busy");
 assert.equal(Object.hasOwn(busy,"command"),false,"to look sends nothing");
});
test("a page that stands somewhere else is not waited for",()=>{
 const said=standing("navigate",{status:"SURFACE_NOT_OBSERVED",data:{url_after:"https://b.invalid/"}});
 assert.deepEqual([said.command,said.screen],["sent","unknown"]);
 assert.match(said.next,/see where it is/u);
 assert.equal(standing("navigate",{status:"SURFACE_NOT_OBSERVED"}).screen,"loading","nothing is known of a page that has not come yet");
});
