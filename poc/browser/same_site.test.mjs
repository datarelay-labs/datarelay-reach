import assert from "node:assert/strict";
import {readFileSync} from "node:fs";
import {test} from "node:test";
import {createExactOriginMatcher,createSiteMatcher} from "./same_site.mjs";

test("the PSL controls generic sibling-host matching",()=>{
 for(const [approved,target,expected] of [
  ["www.naver.com","search.naver.com",true],
  ["naver.com","www.naver.com",true],
  ["naver.com","evil-naver.com",false],
  ["naver.com","naver.com.evil.com",false],
  ["a.co.uk","b.co.uk",false],
  ["co.uk","a.co.uk",false],
  ["a.github.io","b.github.io",false],
  ["en.wikipedia.org","www.wikipedia.org",true],
  ["foo.test","bar.test",false],
  ["a.b.fixture.test","fixture.test",true],
  ["BÜCHER.example","www.xn--bcher-kva.example",true],
  ["a.foo.ck","b.foo.ck",false],
  ["foo.ck","a.foo.ck",false],
  ["www.ck","a.www.ck",true]
 ]){
  assert.equal(createSiteMatcher("https://"+approved).contains("https://"+target+"/page"),expected,
   approved+" vs "+target);
 }
});

test("only eligible HTTPS authorities can extend the approved origin",()=>{
 const site=createSiteMatcher("HTTPS://WWW.FIXTURE.TEST:443");
 assert.equal(site.origin,"https://www.fixture.test");
 assert.equal(site.pslAvailable,true);
 assert.equal(site.contains(new URL("https://search.fixture.test")),true);
 for(const target of [
  "https://search.fixture.test:8443","http://search.fixture.test","http://www.fixture.test",
  "https://name:secret@search.fixture.test","https://name@www.fixture.test",
  "https://search.fixture.test.","https://search..fixture.test","%invalid",null
 ])assert.equal(site.contains(target),false,String(target));
 for(const host of ["127.0.0.1","[::1]","localhost","www.fixture.test.","www..fixture.test"]){
  const exact=createSiteMatcher("https://"+host);
  assert.equal(exact.contains("https://"+host+"/page"),true);
  assert.equal(exact.contains("https://search.fixture.test"),false);
 }
 assert.equal(createSiteMatcher("https://localhost").contains("https://sub.localhost"),false);
 assert.equal(createSiteMatcher("https://127.0.0.1").contains("https://127.0.0.2"),false);
 assert.equal(createExactOriginMatcher(site.origin).contains("https://search.fixture.test"),false);
});

test("an unreadable PSL leaves exact-origin matching available",async()=>{
 // Load the unchanged module where its relative PSL file cannot be resolved.
 const source=readFileSync(new URL("./same_site.mjs",import.meta.url));
 const {createSiteMatcher:withoutPsl}=await import("data:text/javascript;base64,"+source.toString("base64"));
 const site=withoutPsl("https://www.fixture.test");
 assert.equal(site.pslAvailable,false);
 assert.equal(site.contains("https://www.fixture.test/"),true);
 assert.equal(site.contains("https://search.fixture.test/"),false);
});
