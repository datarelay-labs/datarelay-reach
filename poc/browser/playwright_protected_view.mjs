import {credentialSelector} from "./page_extract.mjs";

const frames="iframe, frame";
export const credentialFields=credentialSelector;

export const isolationUnavailable=()=>({status:"FORBIDDEN",data:{credential_isolation:"unavailable"}});

function hasOrdinaryControl(fields){
 const credentials=new Set(fields);
 const forms=new Set(fields.map(field=>field.form).filter(Boolean));
 const controls="a[href], button, input:not([type=hidden]), select, textarea, [role=button], [role=link]";
 function find(root){
   return [...root.querySelectorAll(controls)].some(node=>
     !credentials.has(node)&&!forms.has(node.form??node.closest("form"))&&
     node.getClientRects().length>0&&getComputedStyle(node).visibility==="visible")||
     [...root.querySelectorAll("*")].some(node=>node.shadowRoot&&find(node.shadowRoot));
 }
 return find(document);
}

export async function protectedBrowserView(page,options){
 // Initialization recovery retains its existing conservative reload guard.
 if(!options)return Boolean(await page.locator("iframe, frame, frameset, "+credentialFields).count());
 const {approvedFrame,universal}=options;
 try{
   const main=page.mainFrame?.()??page;
   const entries=[];
   async function enumerate(frame,path){
     const document=path.length?frame:page;
     const locator=document.locator(credentialFields);
     entries.push({frame,path,locator,count:await locator.count()});
     if(page.frames){
       const children=frame.childFrames();
       const count=await document.locator(frames).count();
       if(count!==children.length)throw new Error("Frame enumeration changed");
       for(const [index,child] of children.entries())
         await enumerate(child,[...path,index]);
     }
   }
   await enumerate(main,[]);
   if(page.frames&&page.frames().length!==entries.length)return {denial:isolationUnavailable()};
   if(!universal){
     if(await page.locator("frameset").count()||entries.length>1&&!approvedFrame)
       return {denial:{status:"FORBIDDEN"}};
     for(const {frame,path} of entries){
       if(!path.length)continue;
       const url=frame.url();
       if(path.length!==1||!approvedFrame(url))return {denial:{status:"FORBIDDEN"}};
       const owner=await frame.frameElement();
       try{
         const source=await owner.evaluate(node=>node instanceof HTMLIFrameElement&&
           !node.hasAttribute("srcdoc")&&node.hasAttribute("src")?node.src:null);
         if(source!==url||frame.url()!==url)return {denial:{status:"FORBIDDEN"}};
       }finally{await owner.dispose();}
     }
   }
   const count=entries.reduce((total,entry)=>total+entry.count,0);
   const [top]=entries;
   // Keep the existing refusal for a possible sign-in page. Mixed documents
   // have visible ordinary controls outside the top-document credential form.
   if(!universal&&count)return {denial:{status:"FORBIDDEN"}};
   if(universal&&top.count&&top.locator.evaluateAll&&!await top.locator.evaluateAll(hasOrdinaryControl))
     return {count,denial:{status:"FORBIDDEN"}};
   return {entries,mask:entries.map(({locator})=>locator),count};
 }catch{return {denial:isolationUnavailable()};}
}
