import assert from "node:assert/strict";
import {once} from "node:events";
import {createServer} from "node:https";
import {test} from "node:test";
import {open as openAlerts,row} from "./alert_list.fixture.mjs";
import {openBrowserBinding} from "./browser_binding.mjs";
import {createRelayCertificate} from "./pinned_browser_proxy.mjs";

// The zone of a browser was a constant: a person in New York saw a product of theirs in the time of Seoul, and a report said
// nothing about it. What is asked for has to be what the page has, on both sides of a change of the clock and of midnight.
const HOUR=3_600_000;
const clock=(zone,at)=>new Intl.DateTimeFormat("sv-SE",{timeZone:zone,dateStyle:"short",timeStyle:"medium"}).format(at);
const cases=[
 // [zone, instant, what its wall clock shows]
 ["Asia/Seoul",Date.UTC(2026,11,28,15,0,0),"2026-12-29 00:00:00"],
 ["Asia/Seoul",Date.UTC(2026,11,28,14,59,59),"2026-12-28 23:59:59"],
 ["America/New_York",Date.UTC(2026,2,8,6,59,59),"2026-03-08 01:59:59"],
 ["America/New_York",Date.UTC(2026,2,8,7,0,0),"2026-03-08 03:00:00"],
 ["America/New_York",Date.UTC(2026,10,1,5,30,0),"2026-11-01 01:30:00"],
 ["America/New_York",Date.UTC(2026,10,1,6,30,0),"2026-11-01 01:30:00"],
 ["Asia/Kathmandu",Date.UTC(2026,11,28,18,15,0),"2026-12-29 00:00:00"],
 ["UTC",Date.UTC(2026,11,29,0,0,0),"2026-12-29 00:00:00"]
];

test("a browser has the zone it was opened with, says which, and shows its wall clock over a change of the clock",{timeout:120_000},async t=>{
 const {key,cert,pin}=await createRelayCertificate();
 const server=createServer({key,cert},(_,res)=>res.writeHead(200,{"content-type":"text/html"}).end("<!doctype html><main>Fixture</main>"));
 t.after(async()=>{server.closeAllConnections();await new Promise(resolve=>server.close(resolve));});
 server.listen(0,"127.0.0.1");await once(server,"listening");
 const origin="https://127.0.0.1:"+server.address().port;
 const open=async options=>{
  let page;
  const binding=await openBrowserBinding({origin,pin:"sha256//"+pin,generic:true,allowRequest:()=>true,loginTtlMs:20000,sessionTtlMs:20000,
   attachHuman:async attached=>{page=attached.page;return {revoke:async()=>true,close:async()=>{}};},...options});
  t.after(()=>binding.dispose());
  return {binding,page};
 };
 for(const zone of new Set(cases.map(([zone])=>zone))){
  const {binding,page}=await open({timezoneId:zone,locale:"en-US"});
  const says=await page.evaluate(()=>Intl.DateTimeFormat().resolvedOptions().timeZone);
  // Chromium may know a zone by its older name. Both names are one clock.
  for(const at of [Date.UTC(2026,0,1),Date.UTC(2026,6,1)])assert.equal(clock(says,at),clock(zone,at),zone);
  assert.equal(binding.browserSettings.timezone_id,says);
  if(zone==="America/New_York"){
   const alerts=await openAlerts(t,"1d34e22e","https://aio.isoc.ooo");
   for(const pair of [cases.slice(2,4),cases.slice(4,6)]){
    const [start,end]=pair.map(([,at])=>at);
    alerts.hits=[row("later",end),row("earlier",start)];alerts.total=2;
    const answer=await alerts.list({start,end});
    assert.equal(answer.status,"OK",JSON.stringify(answer));
    assert.deepEqual(answer.data.items.map(item=>item.timestamp),[end,start]);
    const shown=await page.evaluate(items=>items.map(({timestamp})=>
     new Intl.DateTimeFormat("sv-SE",{dateStyle:"short",timeStyle:"medium"}).format(timestamp)),answer.data.items);
    assert.deepEqual(shown,pair.map(([, ,wall])=>wall).reverse());
   }
  }
  for(const [,at,wall] of cases.filter(([name])=>name===zone)){
   assert.equal(clock(zone,at),wall,"the table is right");
   const shown=await page.evaluate(at=>{
    const d=new Date(at),two=n=>String(n).padStart(2,"0");
    return `${d.getFullYear()}-${two(d.getMonth()+1)}-${two(d.getDate())} ${two(d.getHours())}:${two(d.getMinutes())}:${two(d.getSeconds())}`;
   },at);
   assert.equal(shown,wall,`${zone} at ${new Date(at).toISOString()}`);
  }
  await binding.dispose();
 }
 // The hour that comes twice is two instants an hour apart, which a wall clock alone cannot tell.
 assert.equal(cases[5][1]-cases[4][1],HOUR);
 // Nobody chose one: it is UTC, and never the zone of whoever wrote this.
 const {binding}=await open({locale:"en-US"});
 assert.equal(binding.browserSettings.timezone_id,"UTC");
});
