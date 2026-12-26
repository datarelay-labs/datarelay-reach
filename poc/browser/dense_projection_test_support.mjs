import assert from "node:assert/strict";

async function observeAll(ui){
 const pages=[];
 let cursor;
 do{
   const observed=await ui.observe({view:"interactive",...cursor&&{cursor}});
   assert.equal(observed.status,"OK",JSON.stringify(observed).slice(0,300));
   assert.equal(observed.data.reason,"viewport_scope");
   pages.push(observed.data.items.map(({ref,...item})=>({...item,hasRef:typeof ref==="string"})));
   cursor=observed.data.next_cursor;
   assert.ok(pages.length<40,"cursor must terminate");
 }while(cursor);
 return pages;
}

// Use the serial AX path as the oracle. Force each discovered candidate down it,
// retaining the real projector, isolation scans, sorting, paging and ref creation.
export async function assertDenseParity(t,page,ui){
 const evaluateHandle=page.evaluateHandle;
 let forceAX=false,rows;
 page.evaluateHandle=async function(fn,args){
   const array=await evaluateHandle.call(this,fn,args);
   if(fn.name!=="denseViewportInPage")return array;
   rows=await array.evaluate(([rows])=>rows);
   if(!forceAX)return array;
   try{
     return await array.evaluateHandle(([rows,...elements])=>[
       rows.map(row=>({selector:row.selector,place:row.place,needs_ax:true})),...elements
     ]);
   }finally{await array.dispose();}
 };
 try{
   const projected=await observeAll(ui);
   const original=rows;
   assert.ok(original,"dense projection was evaluated");
   const counts={};
   for(const row of original){
     if(row.needs_ax){
       counts[row.fallback]=(counts[row.fallback]??0)+1;
       continue;
     }
     const [node]=await page.locator(row.selector).ariaSnapshotJSON({mode:"ai",boxes:true,depth:1});
     assert.equal(node?.role,row.node.role,row.selector);
     assert.equal(node?.name,row.node.name,row.selector);
   }
   t.diagnostic("Dense AX fallback categories "+JSON.stringify(counts));
   forceAX=true;
   assert.deepEqual(projected,await observeAll(ui));
   return original;
 }finally{page.evaluateHandle=evaluateHandle;}
}
