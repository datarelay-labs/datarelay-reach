// A dense page for observation measurements and ordering tests (shared by bench_observe_stages.mjs and the ordering test).
// It has the shape of a real console page: a toolbar of pointer-cursor elements without a role at the top of the viewport,
// many native controls under it, more pointer-cursor elements after them, and thousands of inert nodes.
export const denseOrigin="https://fixture.invalid";
export const toolbarNames=Object.freeze(["Refresh data","Export view","Filter results","Column settings"]);
export const rowActionNames=Object.freeze(Array.from({length:7},(_,index)=>"Row action "+index));

export function denseObservationHtml({filler=6000,natives=84,below=0}={}){
 const pointer="cursor:pointer;display:inline-block;padding:6px 12px;border:1px solid #888;margin-right:8px";
 const toolbar=toolbarNames.map(name=>`<div style="${pointer}">${name}</div>`).join("");
 const native=Array.from({length:natives},(_,index)=>
   index%3===0?`<button type="button" style="margin:2px">Action ${index}</button>`:
   index%3===1?`<a href="/item/${index}" style="margin:2px">Item link ${index}</a>`:
   `<input aria-label="Field ${index}" value="" style="margin:2px;width:90px">`).join("");
 const rows=rowActionNames.map(name=>`<div style="${pointer}">${name}</div>`).join("");
 return "<!doctype html><meta charset=utf-8><title>Dense observation</title>"+
   `<body style="margin:0;font:13px sans-serif"><div style="position:absolute;top:40px;left:8px">${toolbar}</div>`+
   `<div style="margin:90px 8px 0;width:1100px">${native}<div style="margin-top:12px">${rows}</div></div>`+
   // Controls far below the first screen (a long table): they are part of the page but not of what is on screen.
   (below?`<div style="height:1600px"></div>`+Array.from({length:below},(_,index)=>`<button type="button">Below ${index}</button>`).join(""):"")+
   "<span></span>".repeat(filler)+"</body>";
}
