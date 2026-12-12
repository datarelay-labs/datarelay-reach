// The viewer sizes the product page's viewport to the person's window (Adaptive Viewport, clamped to 1024x576..2560x1440,
// even pixels) and shows the picture pixel for pixel. A person acts on the settled picture, so a test that measures where
// something is waits for it first. Frame pixels equal the product viewport in CSS pixels once settled.
const even=n=>Math.round(n)-Math.round(n)%2;
const clamp=(value,low,high)=>even(Math.min(high,Math.max(low,value)));

const readStage=view=>view.evaluate(()=>{const s=document.getElementById("stage"),i=document.getElementById("screen");
  return {w:s.clientWidth*devicePixelRatio,h:s.clientHeight*devicePixelRatio,nw:i.naturalWidth,nh:i.naturalHeight};});

// Viewer side only: the picture has the size the window asks for, and stays that size across two reads.
export async function waitForSettledPicture(view,{timeoutMs=20000}={}){
 const end=Date.now()+timeoutMs;
 let previous="";
 for(;;){
  const stage=await readStage(view);
  const expected={width:clamp(stage.w,1024,2560),height:clamp(stage.h,576,1440)};
  const state=JSON.stringify([stage.nw,stage.nh]);
  if(stage.nw===expected.width&&stage.nh===expected.height&&state===previous)return expected;
  previous=state;
  if(Date.now()>=end)throw Error("the picture never settled to the window: "+JSON.stringify({stage,expected}));
  await view.waitForTimeout(150);
 }
}

// With the product page at hand: the page's viewport follows the picture too.
export async function waitForSettledViewer(view,product,options){
 const picture=await waitForSettledPicture(view,options);
 const end=Date.now()+(options?.timeoutMs??20000);
 for(;;){
  const now=product.viewportSize();
  if(now.width===picture.width&&now.height===picture.height)return now;
  if(Date.now()>=end)throw Error("the page viewport never matched the picture: "+JSON.stringify({now,picture}));
  await view.waitForTimeout(100);
 }
}
