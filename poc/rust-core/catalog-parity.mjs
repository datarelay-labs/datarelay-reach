import assert from "node:assert/strict";
import {readFileSync,writeFileSync} from "node:fs";
import {searchOperations,describeOperation} from "../mcp/catalog_registry.mjs";
const file=new URL("./catalog-cases.json",import.meta.url);
const apply=c=>{try{return c.kind==="search"?searchOperations(c.input):describeOperation(c.input);}catch{return {error:"INVALID_INPUT"};}};
if(process.argv[2]==="--generate"){
 const discovered=JSON.parse(readFileSync(new URL("../mcp/discovered_catalog.json",import.meta.url),"utf8"));
 const queries=[{}, {query:"native"},{query:"NATIVE user"},{query:"\ufeffnative\u00a0user"},{query:"native\u0085user"},{area:"authentication"},{area:"ids"},{query:"native",page:1,page_size:1},{query:"native",page:2,page_size:1},{page:10000,page_size:50},{page:1.0},{query:"x".repeat(128)},{query:"😀".repeat(64)},{query:"😀".repeat(65)},{query:"x".repeat(129)},{query:"native\n"},{query:null},{page:0},{page:1.5},{page_size:51},{area:"unknown"},{include_unverified:true},{url:"https://fixture.invalid"},{page:true},null,[],...discovered.entries.map(e=>({query:e.id}))];
 const cases=[...queries.map((input,i)=>({name:`search-${i}`,kind:"search",input})),...(["auth.status","user.current","unknown.operation",...discovered.entries.map(e=>e.id)].map(input=>({name:`describe-${input}`,kind:"describe",input})))];
 writeFileSync(file,JSON.stringify(cases.map(c=>({...c,expected:apply(c)})),null,2)+"\n");
}else{
 const cases=JSON.parse(readFileSync(file,"utf8"));
 for(const c of cases)assert.deepEqual(apply(c),c.expected,c.name);
 console.log(`JS catalog parity: ${cases.length}/${cases.length} PASS`);
}
