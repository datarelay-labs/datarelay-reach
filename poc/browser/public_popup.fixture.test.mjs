import assert from "node:assert/strict";
import http from "node:http";
import {once} from "node:events";
import {test} from "node:test";
import {openPlaywrightBinding} from "./playwright_binding.mjs";
import {createBrowserWorkspace} from "../mcp/browser_workspace.mjs";
import {createBrowserMcpServer} from "../mcp/browser_mcp_server.mjs";
import {createDpTargetPolicy} from "../mcp/dp_target.mjs";
import {landPublicFixture,publicAddress} from "./public_fixture.mjs";

// Public-site E2E follow-up: a click that opens a new tab must say so. The caller learns the new page id, and what
// is known about that page (address, title, whether it is still loading) only when it is confirmed. The opener
// stays usable, nothing is invented for a page that has not loaded, and a page that was already open is never
// reported as new.
const firstHost="popup-one.test",otherHost="popup-two.example";

async function withPublicBrowser(body){
  const policy=createDpTargetPolicy({resolve:async host=>
    [firstHost,otherHost].includes(host)?[publicAddress]:["169.254.169.254"]});
  const leave=landPublicFixture();
  const sockets=new Set(),bindings=new Set();
  let first,second;
  // The slow document is held for a fixed time and records when it finished. The stalled one is held until the test lets it go,
  // so what the action reports about it never depends on how fast this machine is.
  const marks={slowEnded:null};
  let releaseStalled;const stalledGate=new Promise(resolve=>{releaseStalled=resolve;});
  const page=(title,markup="")=>"<!doctype html><meta charset=utf-8><title>"+title+"</title><h1>"+title+"</h1>"+markup;
  const server=http.createServer((request,response)=>{
    response.setHeader("Content-Type","text/html");
    const path=new URL(request.url,"http://x").pathname;
    // Headers and the start of the document arrive at once, the rest of the document late: a page that has opened and is
    // still loading. A stalled page sends nothing for a while: the browser has not committed to it yet.
    if(path==="/slow"){response.write("<!doctype html><meta charset=utf-8><title>Slow child</title>");setTimeout(()=>{marks.slowEnded=Date.now();response.end("<h1>Slow child</h1>");},2500);return;}
    if(path==="/stalled"){stalledGate.then(()=>response.end(page("Stalled child")));return;}
    // The headers of a late page arrive after the click has already been answered by a quick settle.
    if(path==="/late"){setTimeout(()=>response.end(page("Late child")),1000);return;}
    if(path==="/child")return response.end(page("Child page"));
    if(path==="/grandchild")return response.end(page("Grandchild page"));
    response.end(page("Opener","<a href=\""+first+"/child\" target=\"_blank\">Open child</a> "+
      "<a href=\""+first+"/slow\" target=\"_blank\">Open slow</a> "+
      "<a href=\""+first+"/stalled\" target=\"_blank\">Open stalled</a> "+
      "<a href=\""+second+"/child?token=private-value#frag\" target=\"_blank\">Open other site</a> "+
      "<button type=\"button\" id=\"two\" onclick=\"window.open('/child');window.open('/grandchild')\">Open two</button> "+
      "<a href=\""+first+"/child\" target=\"_blank\" rel=\"noopener noreferrer\">Open child detached</a> "+
      "<a href=\""+first+"/late\" target=\"_blank\" rel=\"noopener noreferrer\">Open late page</a> "+
      "<button type=\"button\" id=\"later\" onclick=\"setTimeout(()=>window.open('/child'),600)\">Open later</button> "+
      "<button type=\"button\" id=\"none\" onclick=\"document.title='changed'\">No popup</button> "+
      "<a href=\"/child\">Same tab</a>"));
  });
  server.on("connection",socket=>{sockets.add(socket);socket.once("close",()=>sockets.delete(socket));});
  server.listen(0,"127.0.0.1");await once(server,"listening");
  first="http://"+firstHost+":"+server.address().port;second="http://"+otherHost+":"+server.address().port;
  const registry={list:()=>[],select:()=>({status:"SITE_UNAVAILABLE"}),changing:()=>false};
  const workspace=createBrowserWorkspace({owner:"grant-popup",member:"popup",resource:"https://gateway.test/mcp",registry,
    preparePublic:async args=>{
      const binding=await openPlaywrightBinding({publicContext:true,generic:true,resolveDestination:policy.resolveDestination,loginTtlMs:30000,sessionTtlMs:null,idleTtlMs:30000,
        signal:args.signal,onClosed:args.onEnded,registeredOrigin:args.registeredOrigin});
      bindings.add(binding);
      return binding;
    }});
  const mcp=createBrowserMcpServer(null,{workspace,browserControlAvailable:()=>false});
  const call=async(name,args={})=>JSON.parse((await mcp.handlers.callTool({params:{name,arguments:args}},{})).content[0].text);
  const opener=async()=>{
    const nav=await call("browser_navigate",{url:first+"/"});
    assert.equal(nav.status,"OK",JSON.stringify(nav));
    return nav.page_id;
  };
  const act=async(page_id,role,name)=>{
    const seen=await call("browser_observe",{view:"target",target:{role,name},page_id});
    assert.equal(seen.status,"OK",JSON.stringify(seen).slice(0,300));
    return call("browser_act_ref",{kind:"click",page_id,ref:seen.data.items[0].ref,revision:seen.data.revision});
  };
  try{await body({call,opener,act,first,second,marks,releaseStalled});}
  finally{
    releaseStalled();
    await Promise.allSettled([mcp.server.close(),workspace.close()]);
    await Promise.allSettled([...bindings].map(binding=>binding.dispose()));
    for(const socket of sockets)socket.destroy();
    await new Promise(resolve=>server.close(resolve));
    leave();
  }
}

test("P1 popup a link that opens a tab reports the new page, confirmed, and the opener stays usable",{timeout:90000},async()=>{
  await withPublicBrowser(async({call,opener,act,first})=>{
    const page_id=await opener();
    const clicked=await act(page_id,"link","Open child");
    assert.equal(clicked.status,"OK",JSON.stringify(clicked).slice(0,400));
    assert.equal(clicked.data.page_ids?.length,1,"exactly the one new page is reported: "+JSON.stringify(clicked.data).slice(0,400));
    const [childId]=clicked.data.page_ids;
    assert.notEqual(childId,page_id);
    assert.deepEqual(clicked.data.opened_pages,[{page_id:childId,url:first+"/child",title:"Child page",loading:false}]);
    // The reported page is addressable at once, and the page that opened it is still the same usable page.
    const child=await call("browser_observe",{view:"compact",page_id:childId});
    assert.equal(child.status,"OK",JSON.stringify(child).slice(0,300));
    const original=await call("browser_observe",{view:"compact",page_id});
    assert.equal(original.status,"OK",JSON.stringify(original).slice(0,300));
    assert.ok(original.data.items.some(item=>item.name==="Open child"));
    const listing=await call("site_list");
    assert.ok([childId,page_id].every(id=>listing.pages.some(entry=>entry.page_id===id)),JSON.stringify(listing.pages));
  });
});

test("P1 popup a page that is still loading says so, and one the browser has not committed to yet is never invented",{timeout:90000},async()=>{
  await withPublicBrowser(async({call,opener,act,marks,releaseStalled})=>{
    const page_id=await opener();
    const clicked=await act(page_id,"link","Open slow");
    const returnedAt=Date.now();
    assert.equal(clicked.status,"OK",JSON.stringify(clicked).slice(0,400));
    const [entry]=clicked.data.opened_pages??[];
    assert.ok(entry,JSON.stringify(clicked.data).slice(0,400));
    assert.equal(entry.page_id,clicked.data.page_ids[0]);
    assert.equal(entry.loading,true);
    assert.equal(entry.title,undefined,"no title is reported for a document that cannot be read yet");
    // Ordered against the server's own record of when the document finished, not against a stopwatch that also counts the
    // observation before the click: an action that waited for the load would only return after the document had ended.
    assert.ok(marks.slowEnded===null||returnedAt<marks.slowEnded,"the action does not wait for a slow popup to finish loading");

    const stalled=await act(page_id,"link","Open stalled");
    assert.equal(stalled.status,"OK",JSON.stringify(stalled).slice(0,400));
    assert.equal(stalled.data.opened_pages,undefined,"a page that has not produced a first response is not reported yet");
    assert.equal(stalled.data.page_ids,undefined);
    // It is a page like any other as soon as it exists.
    releaseStalled();
    const known=new Set((await call("site_list")).pages.map(item=>item.page_id));
    const until=Date.now()+8000;
    let appeared;
    while(!appeared&&Date.now()<until){
      appeared=(await call("site_list")).pages.find(item=>!known.has(item.page_id));
      if(!appeared)await new Promise(resolve=>setTimeout(resolve,200));
    }
    assert.ok(appeared,"the stalled page is listed once it has opened");
  });
});

test("P1 popup the reported address of another site carries no query or fragment, only what was opened is new",{timeout:90000},async()=>{
  await withPublicBrowser(async({opener,act,second})=>{
    const page_id=await opener();
    const other=await act(page_id,"link","Open other site");
    assert.equal(other.status,"OK",JSON.stringify(other).slice(0,400));
    const [entry]=other.data.opened_pages??[];
    assert.ok(entry,JSON.stringify(other.data).slice(0,400));
    assert.equal(entry.url,second+"/child");
    assert.doesNotMatch(JSON.stringify(other),/private-value|frag/u);
    // Two pages opened by one click are both new; the page opened earlier is not reported again.
    const two=await act(page_id,"button","Open two");
    assert.equal(two.status,"OK",JSON.stringify(two).slice(0,400));
    assert.equal(two.data.page_ids?.length,2,JSON.stringify(two.data).slice(0,400));
    assert.ok(!two.data.page_ids.includes(entry.page_id),"a page that was already open is not new");
    assert.deepEqual(two.data.opened_pages.map(item=>item.title).sort(),["Child page","Grandchild page"]);
  });
});

test("P1 popup an action that opens nothing reports nothing",{timeout:90000},async()=>{
  await withPublicBrowser(async({opener,act})=>{
    const page_id=await opener();
    const quiet=await act(page_id,"button","No popup");
    assert.equal(quiet.status,"OK",JSON.stringify(quiet).slice(0,400));
    assert.equal(quiet.data.page_ids,undefined);
    assert.equal(quiet.data.opened_pages,undefined);
    const same=await act(page_id,"link","Same tab");
    assert.equal(same.data?.page_ids,undefined);
    assert.equal(same.data?.opened_pages,undefined);
  });
});

test("P1 popup a link that opens a detached tab (noopener, as external links usually do) reports the new page",{timeout:90000},async()=>{
  await withPublicBrowser(async({call,opener,act,first})=>{
    const page_id=await opener();
    const clicked=await act(page_id,"link","Open child detached");
    assert.equal(clicked.status,"OK",JSON.stringify(clicked).slice(0,400));
    assert.equal(clicked.data.page_ids?.length,1,"the detached page is reported on the first response: "+JSON.stringify(clicked.data).slice(0,400));
    const [childId]=clicked.data.page_ids;
    assert.deepEqual(clicked.data.opened_pages,[{page_id:childId,url:first+"/child",title:"Child page",loading:false}]);
    const child=await call("browser_observe",{view:"compact",page_id:childId});
    assert.equal(child.status,"OK",JSON.stringify(child).slice(0,300));
  });
});

test("P1 popup a page opened a moment after the click is reported by the click, or at once by the next call",{timeout:90000},async()=>{
  await withPublicBrowser(async({call,opener,act,first})=>{
    const page_id=await opener();
    const clicked=await act(page_id,"button","Open later");
    assert.equal(clicked.status,"OK",JSON.stringify(clicked).slice(0,400));
    const listed=clicked.data.page_ids??[];
    if(listed.length===0){
      // The page had not been created when the click answered: it is never lost; the same page list names it as soon as it exists.
      let found=null;
      for(let i=0;i<40&&!found;i++){
        await new Promise(resolve=>setTimeout(resolve,100));
        found=(await call("site_list")).pages.find(entry=>entry.page_id!==page_id)??null;
      }
      assert.ok(found,"the delayed page appears in the page list");
      // Its destination is verified by reading the page, not by trusting that the click led where it was expected.
      const overview=await call("browser_observe",{view:"overview",page_id:found.page_id});
      assert.equal(overview.status,"OK",JSON.stringify(overview).slice(0,300));
      assert.equal(overview.data.origin,first);
      assert.equal(overview.data.title,"Child page");
    }else{
      assert.equal(listed.length,1);
      assert.equal(clicked.data.opened_pages[0].url,first+"/child");
    }
  });
});

test("P1 popup a link to a new tab whose first document is slow to commit is reported by the click that opened it",{timeout:90000},async()=>{
  await withPublicBrowser(async({call,opener,act,first})=>{
    const page_id=await opener();
    const clicked=await act(page_id,"link","Open late page");
    assert.equal(clicked.status,"OK",JSON.stringify(clicked).slice(0,400));
    assert.equal(clicked.data.page_ids?.length,1,"the tab is on the first response: "+JSON.stringify(clicked.data).slice(0,400));
    const [lateId]=clicked.data.page_ids;
    assert.equal(clicked.data.opened_pages[0].page_id,lateId);
    const seen=await call("browser_observe",{view:"overview",page_id:lateId});
    assert.equal(seen.status,"OK",JSON.stringify(seen).slice(0,300));
    assert.equal(seen.data.origin,first);
  });
});
