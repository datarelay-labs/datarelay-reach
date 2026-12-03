const frames="iframe, frame, frameset";
const credentials='input[type="password"], input[autocomplete*="password"], input[autocomplete="one-time-code"]';

export async function protectedBrowserView(page,{approvedFrame=null,semantic=false}={}){
 const fields=credentials+(semantic?", [data-secret]":"");
 if(!await page.locator(frames+", "+fields).count())return false;
 if(!approvedFrame)return true;
 if(await page.locator("frameset, "+fields).count())return true;
 const frameCount=await page.locator("iframe, frame").count();
 if(!frameCount)return true;
 const children=page.mainFrame().childFrames();
 if(children.length!==frameCount)return true;
 for(const frame of children){
   try{
     const url=frame.url();
     if(frame.childFrames().length||!approvedFrame(url))return true;
     const owner=await frame.frameElement();
     try{
       const source=await owner.evaluate(node=>node instanceof HTMLIFrameElement&&
         !node.hasAttribute("srcdoc")&&node.hasAttribute("src")?node.src:null);
       if(source!==url||await frame.locator(fields).count()||frame.url()!==url||!approvedFrame(url))return true;
     }finally{await owner.dispose();}
   }catch{return true;}
 }
 return false;
}
