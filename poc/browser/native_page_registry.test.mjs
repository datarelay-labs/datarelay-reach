import assert from "node:assert/strict";
import {EventEmitter} from "node:events";
import {test} from "node:test";
import {createNativePageRegistry} from "./native_page_registry.mjs";
import {createSiteMatcher} from "./same_site.mjs";

const approved="https://www.fixture.test";
const sibling="https://search.fixture.test";

function fixture(initial=approved){
 const context=new EventEmitter(),page=new EventEmitter(),frame={};
 let url=initial;
 context.pages=()=>[page];
 page.url=()=>url;
 page.mainFrame=()=>frame;
 page.isClosed=()=>false;
 page.opener=async()=>null;
 const tabs=createNativePageRegistry(context,approved,createSiteMatcher(approved));
 return {tabs,page,navigate(next){
  url=next;
  page.emit("framenavigated",frame);
 }};
}

test("a sibling navigation and return preserve the app tab and its ID",()=>{
 const {tabs,page,navigate}=fixture();
 const entry=tabs.find(page);
 for(const url of [sibling,approved]){
  navigate(url+"/page");
  assert.equal(entry.origin,url);
  assert.equal(entry.visitedExternal,false);
  assert.deepEqual(tabs.app(),[entry]);
  assert.deepEqual(tabs.list(),[entry]);
 }
});

test("different-site navigation marks the tab external while preserving its ID",()=>{
 const {tabs,page,navigate}=fixture();
 const entry=tabs.find(page);
 navigate("https://login.example-idp.test");
 assert.equal(entry.visitedExternal,true);
 assert.deepEqual(tabs.app(),[]);
 assert.deepEqual(tabs.list(),[entry]);
 navigate(approved);
 assert.deepEqual(tabs.app(),[entry]);
 assert.equal(entry.visitedExternal,true);
});

test("a tab opened off-site records an approved visit only after an approved commit",()=>{
 const {tabs,page,navigate}=fixture("https://external.test");
 const entry=tabs.find(page);
 assert.equal(entry.visitedExternal,true);
 assert.equal(entry.visitedApproved,false);
 navigate(sibling);
 assert.equal(entry.visitedExternal,true);
 assert.equal(entry.visitedApproved,true);
});
