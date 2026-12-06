import {credentialSelector} from "./page_extract.mjs";

const frames="iframe, frame";
export const credentialFields=credentialSelector;

export const isolationUnavailable=()=>({status:"FORBIDDEN",data:{credential_isolation:"unavailable"}});

function outsideControls(fields,selector){
 const credentials=new Set(fields);
 const forms=new Set(fields.map(field=>field.form).filter(Boolean));
 const controls='a[href], area[href], button, input:not([type=hidden]), select, textarea, summary, '+
   '[contenteditable]:not([contenteditable=false]), [role~=button], [role~=link], [role~=tab], [role~=menuitem], '+
   '[role~=menuitemcheckbox], [role~=menuitemradio], [role~=treeitem], [role~=checkbox], [role~=radio], '+
   '[role~=combobox], [role~=listbox], [role~=option], [role~=textbox], [role~=searchbox], [role~=switch], '+
   '[role~=slider], [role~=spinbutton]';
 function excluded(node){
   for(let current=node;current;current=current.parentElement??current.getRootNode().host){
     if(credentials.has(current)||current.matches(selector)||forms.has(current)||forms.has(current.form))return true;
   }
   return false;
 }
 function find(root){
   let count=0;
   for(const node of root.querySelectorAll("*")){
     if(node.matches(controls)&&!excluded(node)&&
        (node.checkVisibility?.({visibilityProperty:true})??
         (node.getClientRects().length>0&&getComputedStyle(node).visibility==="visible")))count++;
     if(node.shadowRoot)count+=find(node.shadowRoot);
   }
   return count;
 }
 return find(document);
}

export async function protectedBrowserView(page,options){
 // Initialization recovery retains its existing conservative reload guard.
 if(!options)return Boolean(await page.locator("iframe, frame, frameset, "+credentialFields).count());
 const {approvedFrame,universal,overview=false,loginDominanceK=0,mainStatus,onLoginDominance}=options;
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
   if(!universal&&count)return {denial:{status:"FORBIDDEN"}};
   let loginPage=false;
   if(universal){
     const status=mainStatus?.();
     const outside=(top.count||onLoginDominance)&&top.locator.evaluateAll?
       await top.locator.evaluateAll(outsideControls,credentialFields):0;
     if((top.count&&!top.locator.evaluateAll)||!Number.isSafeInteger(outside)||outside<0)return {denial:isolationUnavailable()};
     onLoginDominance?.({credential_fields:top.count,outside_controls:outside});
     loginPage=status===401||top.count>0&&outside<=loginDominanceK;
   }
   const result={entries,mask:entries.map(({locator})=>locator),count,loginPage};
   return loginPage&&!overview?{...result,denial:{status:"FORBIDDEN"}}:result;
 }catch{return {denial:isolationUnavailable()};}
}
