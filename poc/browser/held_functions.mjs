// A function that runs in the page is sent there as text with every call. The Native reads are one function of more than half a
// megabyte, and sending and compiling it took far longer than the read it made: 134 ms against 8 ms for a small one, some forty
// times over for the plan of one comment. A function that large is put into the document once and called there from then on.
const LARGE=65536;
const sources=new WeakMap(),holding=new WeakSet();

/** Lets `page.evaluate` keep its large functions in the document they run in. Nothing of the page can reach them. */
export function holdLargeFunctions(page){
 if(holding.has(page)||typeof page.evaluateHandle!=="function")return page;
 holding.add(page);
 const evaluate=page.evaluate.bind(page),held=new Map();
 const place=async source=>page.evaluateHandle(`({run:${source}})`);
 page.evaluate=async(run,...input)=>{
  if(typeof run!=="function")return evaluate(run,...input);
  let source=sources.get(run);
  if(source===undefined)sources.set(run,source=String(run));
  if(source.length<LARGE)return evaluate(run,...input);
  let placed=held.get(run);
  // A new document has none of them. That is asked before the call and never found out by it: a call that may have written
  // something is not made a second time.
  if(placed&&!await placed.then(handle=>handle.evaluate(()=>true)).catch(()=>false)){
   if(held.get(run)===placed)held.delete(run);
   void placed.then(handle=>handle.dispose()).catch(()=>{});
   placed=held.get(run);
  }
  if(!placed){
   placed=place(source);
   held.set(run,placed);
   placed.catch(()=>{if(held.get(run)===placed)held.delete(run);});
  }
  const handle=await placed;
  // A failure reads the same however the function got there: its readers know the words of a page call.
  try{return await handle.evaluate((own,given)=>(0,own.run)(given),...input);}
  catch(error){
   if(typeof error?.message==="string")error.message=error.message.replace(/^jsHandle\.evaluate: /u,"page.evaluate: ");
   throw error;
  }
 };
 return page;
}
