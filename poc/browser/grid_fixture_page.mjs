// P1-03 / C-06 (ChatGPT E2E, 2026-12-13): a grid whose scrolling centre pane is wider than its viewport, with a pinned
// action pane beside it, returned every data row twice: once with its data and once as an actions-only row, so five alerts
// were reported as ten. The centre row's box extends under the pinned pane, so the two panes were not recognised as
// side by side. Panes are told apart by what each pane shows, not by how far its content overflows.
export const grid=({rows,pinnedLeft=false})=>{
 const header=(cols,pane)=>`<div role="row" aria-rowindex="1" class="r h ${pane}">${cols}</div>`;
 const center=Array.from({length:rows},(_,i)=>`<div role="row" aria-rowindex="${i+2}" class="r c">`+
  `<div role="gridcell" aria-colindex="${pinnedLeft?2:1}" style="width:300px">Alert ${i+1}</div>`+
  `<div role="gridcell" aria-colindex="${pinnedLeft?3:2}" style="width:300px">Open ${i+1}</div>`+
  `<div role="gridcell" aria-colindex="${pinnedLeft?4:3}" style="width:300px">Host ${i+1}</div></div>`).join("");
 const right=Array.from({length:rows},(_,i)=>`<div role="row" aria-rowindex="${i+2}" class="r p"><div role="gridcell" aria-colindex="${pinnedLeft?5:4}"><button>Menu</button></div></div>`).join("");
 const left=pinnedLeft?`<div class="pane l">${header(`<div role="columnheader" aria-colindex="1">Select</div>`,"l")}`+
  Array.from({length:rows},(_,i)=>`<div role="row" aria-rowindex="${i+2}" class="r l"><div role="gridcell" aria-colindex="1"><input type="checkbox"></div></div>`).join("")+`</div>`:"";
 return `<style>
  body{margin:0}.g{position:relative;width:700px;height:300px;overflow:hidden}
  .pane{position:absolute;top:0}.l{left:0;width:60px}.v{position:absolute;top:0;left:${pinnedLeft?60:0}px;width:${pinnedLeft?480:540}px;overflow:hidden}
  .wide{width:900px}.p{width:160px}.r{display:flex;height:30px;box-sizing:border-box}.pane.p{left:540px;width:160px}
 </style>
 <div role="treegrid" aria-rowcount="${rows+1}" class="g">${left}
  <div class="v"><div class="wide">${header(`<div role="columnheader" aria-colindex="${pinnedLeft?2:1}" style="width:300px">Alert</div><div role="columnheader" aria-colindex="${pinnedLeft?3:2}" style="width:300px">State</div><div role="columnheader" aria-colindex="${pinnedLeft?4:3}" style="width:300px">Host</div>`,"c")}${center}</div></div>
  <div class="pane p">${header(`<div role="columnheader" aria-colindex="${pinnedLeft?5:4}">Actions</div>`,"p")}${right}</div></div>`;
};
