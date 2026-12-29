export const textDocumentLimits=Object.freeze({default:4096,max:16384,keys:32});

const mediaPattern=/^(?:text\/(?!html$)[a-z0-9!#$&^_.+-]+|application\/(?:json|xml|[a-z0-9!#$&^_.+-]+\+(?:json|xml)))$/u;
export function textDocumentMediaType(value){
 const type=value?.split(";",1)[0].trim().toLowerCase();
 return type&&type!=="application/xhtml+xml"&&mediaPattern.test(type)?type:null;
}

export function jsonStructure(text){
 try{
   const value=JSON.parse(text);
   if(value===null)return {kind:"null"};
   if(Array.isArray(value))return {kind:"array",length:value.length};
   if(typeof value==="object")return {kind:"object",keys:Object.keys(value).slice(0,textDocumentLimits.keys).map(key=>key.toWellFormed())};
   return {kind:typeof value};
 }catch{return undefined;}
}

// Shared with the browser viewer. Offsets count code points, including each replaced lone surrogate.
export function textDocumentPage(source,{offset=0,page_size=textDocumentLimits.default}={}){
 let count=0,start=0,end=0;
 for(let i=0;i<source.length;){
   const first=source.charCodeAt(i);
   const second=source.charCodeAt(i+1);
   const width=first>=0xd800&&first<=0xdbff&&second>=0xdc00&&second<=0xdfff?2:1;
   if(count===offset)start=i;
   if(count<offset+page_size)end=i+width;
   count++;
   i+=width;
 }
 const text=offset<count?source.slice(start,end).toWellFormed():"";
 const next=offset+page_size;
 return {text,count,truncated:next<count,next_cursor:next<count?next:null};
}

export function decodeTextDocument(bytes,contentType){
 const charset=/;\s*charset\s*=\s*(?:"([^"]+)"|([^;\s]+))/iu.exec(contentType);
 let decoder;
 try{decoder=new TextDecoder(charset?.[1]??charset?.[2]??"utf-8");}
 catch{decoder=new TextDecoder();}
 return decoder.decode(bytes);
}

// The viewer is Chromium's plain text document. The browser returns only a page of its text node.
function viewerDocument({read,offset,page_size},pageText){
 const type=document.contentType;
 const state=document.readyState;
 const origin=performance.timeOrigin;
 const decodedBytes=performance.getEntriesByType?.("navigation")[0]?.decodedBodySize;
 const body=document.body;
 const pre=body?.firstElementChild;
 const viewer=!!body&&(body.childNodes.length===0||
   (body.childNodes.length===1&&pre?.localName==="pre"&&
     Array.prototype.every.call(pre.childNodes,node=>node.nodeType===3)));
 const page=read&&viewer&&state==="complete"?pageText(pre?.textContent??"",{offset,page_size}):null;
 return {type,state,origin,decodedBytes,page};
}

// A string given to page.evaluate is an expression, not a function to call: build the invocation itself.
const viewerProjection=input=>`(${viewerDocument})(${JSON.stringify(input)},${textDocumentPage})`;
const readTimeoutMs=1500;
const responseBodyMaxBytes=16*1024*1024;
async function boundedRead(read){
 let timer;
 try{
   return await Promise.race([read(),new Promise(resolve=>{timer=setTimeout(resolve,readTimeoutMs,null);})]);
 }catch{return null;}finally{clearTimeout(timer);}
}

export async function readTextDocument(page,input,response,previous){
 if(!/^https?:/iu.test(page.url()))return {unsupported:true};
 const args={offset:input.offset??0,page_size:input.page_size??textDocumentLimits.default};
 const probe=read=>boundedRead(()=>page.evaluate(viewerProjection({...args,read})));
 const before=await probe(false);
 if(!before)return {changed:true};
 const domType=textDocumentMediaType(before.type);
 if(!domType)return {unsupported:true};
 const mediaType=response?.mediaType??domType;
 if(previous&&before.origin!==previous.origin)return {changed:true};
 const length=response?.headers["content-length"];
 const encoding=response?.headers["content-encoding"];
 const byteCount=(!encoding||encoding.toLowerCase()==="identity")&&/^\d+$/u.test(length)&&
   Number.isSafeInteger(Number(length))?Number(length):
   Number.isSafeInteger(before.decodedBytes)&&before.decodedBytes>0?before.decodedBytes:undefined;
 let mode=previous?.mode;
 let source=previous?.source;
 if(source===undefined&&before.state==="complete"&&mode!=="viewer"&&response&&byteCount!==undefined&&byteCount<=responseBodyMaxBytes){
   // A document response is read from Chromium's retained network body. Playwright's body refetch fallback
   // excludes normal document requests. Avoid even its speculative-prefetch exception.
   const bytes=await boundedRead(async()=>{
     const headers=await response.response.request().allHeaders();
     return headers["sec-purpose"]?.startsWith("prefetch")?null:response.response.body();
   });
   if(bytes&&bytes.length<=responseBodyMaxBytes&&(!byteCount||bytes.length)){
     source=decodeTextDocument(bytes,response.headers["content-type"]);
     mode="response";
   }
 }
 const after=await probe(source===undefined&&mode!=="response");
 if(!after||after.origin!==before.origin||after.state!==before.state||after.type!==before.type)return {changed:true};
 if(after.state!=="complete")return {loading:true};
 const result=source===undefined?after.page:textDocumentPage(source,args);
 if(!result)return mode==="response"?{changed:true}:{unsupported:true};
 const structure=args.offset===0&&!result.truncated?jsonStructure(result.text):undefined;
 return {origin:before.origin,mode:mode??"viewer",source,data:{...result,media_type:mediaType,
   ...(byteCount===undefined?{}:{byte_count:byteCount}),...(structure?{structure}:{})}};
}
