import {test} from "node:test";
import assert from "node:assert/strict";
import {runInNewContext} from "node:vm";
import {decodeTextDocument,jsonStructure,readTextDocument,textDocumentLimits,textDocumentMediaType,textDocumentPage} from "./text_document.mjs";

test("C45 fixed text bounds and lossless Unicode code-point paging",()=>{
 assert.deepEqual(textDocumentLimits,{default:4096,max:16384,keys:32});
 const source="a😀\u0000\u2028\u2029\ud800\r\n".repeat(3000);
 for(const page_size of [undefined,16384]){
   const first=textDocumentPage(source,page_size?{page_size}:{});
   assert.equal(first.next_cursor,page_size??4096);
   assert.equal(first.count,24000);
 }
 const decoded=source.toWellFormed(),parts=[];
 let offset=0;
 do{
   const page=textDocumentPage(source,{offset,page_size:3001});
   parts.push(page.text);
   assert.equal(page.truncated,page.next_cursor!==null);
   offset=page.next_cursor;
 }while(offset!==null);
 assert.deepEqual(Buffer.from(parts.join("")),Buffer.from(decoded));
 assert.equal(JSON.parse(JSON.stringify(parts))[0],parts[0]);
 assert.deepEqual(textDocumentPage("",{}),{text:"",count:0,truncated:false,next_cursor:null});
});

test("C45 text MIME recognition and decoding preserve NUL and replace invalid UTF-8",()=>{
 for(const type of ["application/json","application/xml","application/vendor+json","text/plain","text/csv","text/markdown"])
   assert.equal(textDocumentMediaType(type+"; charset=UTF-8"),type);
 for(const type of ["text/html","application/xhtml+xml","application/octet-stream","image/svg+xml"])
   assert.equal(textDocumentMediaType(type),null);
 assert.equal(decodeTextDocument(Buffer.from([0xef,0xbb,0xbf,0x61,0xff,0,0x62]),"text/plain; charset=UTF-8"),"a�\0b");
});

test("C45 JSON structure is bounded and handles deeply nested or malformed values",()=>{
 const keys=Array.from({length:40},(_,i)=>"k"+i);
 assert.deepEqual(jsonStructure(JSON.stringify(Object.fromEntries(keys.map(key=>[key,null])))),{kind:"object",keys:keys.slice(0,32)});
 assert.deepEqual(jsonStructure("[".repeat(7000)+"]".repeat(7000)),{kind:"array",length:1});
 for(const [text,kind] of [['"x"',"string"],["1","number"],["true","boolean"],["null","null"]])
   assert.deepEqual(jsonStructure(text),{kind});
 assert.equal(jsonStructure("{"),undefined);
});

test("C45 viewer fallback pages a 10 MiB line in the renderer and normalizes lone surrogates",async()=>{
 const source="x".repeat(10*1024*1024-3)+"😀\ud800";
 const pre={localName:"pre",childNodes:[{nodeType:3}],textContent:source};
 const document={contentType:"text/plain",readyState:"complete",body:{firstElementChild:pre,childNodes:[pre]}};
 const page={url:()=>"https://fixture.invalid/",evaluate:async expression=>
   runInNewContext(expression,{document,performance:{timeOrigin:1}})};
 const result=await readTextDocument(page,{offset:10*1024*1024-4,page_size:4},null);
 assert.deepEqual(JSON.parse(JSON.stringify(result.data)),{
   media_type:"text/plain",text:"x😀�",count:10*1024*1024-1,truncated:false,next_cursor:null
 });
 const dataPage={...page,url:()=>"data:text/plain,private",evaluate:()=>assert.fail("must not evaluate")};
 assert.deepEqual(await readTextDocument(dataPage,{},null),{unsupported:true});
});

test("C45 retained text stays exact across continuation and a loading transition goes stale",async()=>{
 const document={contentType:"text/plain",readyState:"complete",body:{childNodes:[]}};
 const page={url:()=>"https://fixture.invalid/",evaluate:async expression=>
   runInNewContext(expression,{document,performance:{timeOrigin:1}})};
 const raw=Buffer.from("\ufeffa\r\n\0😀b");
 let reads=0;
 const response={mediaType:"text/plain",headers:{"content-type":"text/plain","content-length":String(raw.length)},
   response:{request:()=>({allHeaders:async()=>({})}),body:async()=>{reads++;return raw;}}};
 const first=await readTextDocument(page,{page_size:4},response);
 assert.equal(first.data.text,"a\r\n\0");
 assert.equal(first.data.byte_count,raw.length);
 assert.equal(first.data.next_cursor,4);
 const next=await readTextDocument(page,{offset:4,page_size:2},response,first);
 assert.equal(next.data.text,"😀b");
 assert.equal(reads,1);
 document.readyState="loading";
 const changing={...page,evaluate:async expression=>{
   const result=await page.evaluate(expression);
   document.readyState="complete";
   return result;
 }};
 assert.deepEqual(await readTextDocument(changing,{},response),{changed:true});
});
