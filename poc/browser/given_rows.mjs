// Which rows of a table that draws its rows while it is scrolled were given already, and whether that can be told for sure.
//
// A row is known by the number the page gives it; else by its key; else by the place where it stands in the scrolled content. Text alone
// never tells one row from another, because two records can read alike. At a place that was read once nothing is given a second time.
// What does not fit to what was read before (a table that was ordered anew, got new records or measured its rows again) makes the
// reading unsure, and then it does not call itself complete.
// The lines at the foot of a table (its totals) are there in every window, at the end or held in view: they are given once and say
// nothing about the place of the records.

/** Closer to each other than half of the lower one: the same place, measured again. */
const together=(left,right)=>Math.abs(left.y-right.y)<Math.min(left.height,right.height)*0.45;
const middle=values=>values.sort((a,b)=>a-b)[Math.floor(values.length/2)];
const bandOf=y=>Math.floor(y/32);
/** One record of which a value changed by itself, such as a clock: most of its cells are the same. */
const alike=(left,right)=>left.text===right.text||left.cells.length===right.cells.length&&
 left.cells.filter((cell,at)=>cell===right.cells[at]).length*2>left.cells.length;

export function givenRows(){
 const numbers=new Map(),keys=new Map(),places=new Map(),by=new Set(),feet=new Set();
 let covered=[];
 let size=0,unsure=false,apart=false;
 const ofKey=key=>keys.get(key)??[];
 const read=row=>covered.some(([from,to])=>row.y+row.height/2>from&&row.y+row.height/2<to);
 /** The row that was given for this one, or undefined. */
 const given=row=>{
  if(row.number!==null)return numbers.get(row.number);
  // A key with other values at another place is the key of a place in the window, not of a record.
  if(row.key!==null)return ofKey(row.key).find(old=>together(old,row))??ofKey(row.key).find(old=>old.text===row.text);
  for(let band=bandOf(row.y-row.height/2);band<=bandOf(row.y+row.height/2);band++){
   const old=places.get(band)?.find(old=>together(old,row));
   if(old)return old;
  }
  return undefined;
 };
 /** A page may place its rows a little off each time. By how much, in this window, is known where rows have a number or a key. */
 function drift(rows){
  const moves=rows.flatMap(row=>{
   const old=row.number!==null?numbers.get(row.number):row.key!==null?ofKey(row.key).find(({text})=>text===row.text):undefined;
   return old?[old.y-row.y]:[];
  });
  if(!moves.length)return 0;
  const move=middle(moves);
  // By a row or more: something came or went before them, or was measured anew. Numbers say it by themselves.
  if(rows.some(({number})=>number===null)&&Math.abs(move)>=middle(rows.map(({height})=>height)))unsure=true;
  return move;
 }
 /** Whether a row is new. */
 function isNew(row){
  const old=given(row);
  if(row.number!==null){
   // The same record under another number.
   const before=row.key===null?undefined:ofKey(row.key).find(({text})=>text===row.text);
   if(before&&before.number!==row.number||old&&row.key!==null&&old.key!==row.key&&!alike(old,row))unsure=true;
   return !old;
  }
  if(old){if(!together(old,row)||row.key===null&&!alike(old,row))unsure=true;return false;}
  if(!read(row))return true;
  // Something else at a place that was read before.
  unsure=true;
  return row.key!==null;
 }
 return Object.freeze({
  get size(){return size;},get unsure(){return unsure;},
  /** How many of the rows that were given are lines at the foot. */
  get feet(){return feet.size;},
  /** Whether the last window held no record that was given before: some may lie between. */
  get apart(){return apart;},
  /** By what the rows were told apart, the weakest that was needed. */
  get known_by(){return ["place","key","number"].find(what=>by.has(what));},
  /** Which of the rows of a window are new, by their place in it. `scrolled` is how far the table is scrolled, and
   *  `scale` how much larger the page shows it: rows are measured as they are shown. */
  fresh(marks,scrolled,scale=1){
   const measured=marks.filter(({foot})=>foot===undefined).map(({number,key,cells,top,height})=>({number,key,cells,text:JSON.stringify(cells),y:top/scale+scrolled,height:Math.max(1,height/scale)}));
   const off=drift(measured),now=measured.map(row=>({...row,y:row.y+off})),fresh=[];
   now.forEach((row,at)=>{if(isNew(row))fresh.push(at);});
   for(const at of fresh){
    const row=now[at];
    size++;
    by.add(row.number!==null?"number":row.key!==null?"key":"place");
    if(row.number!==null)numbers.set(row.number,row);
    if(row.key!==null)keys.set(row.key,[...ofKey(row.key),row]);
    if(row.number===null&&row.key===null)places.set(bandOf(row.y),[...(places.get(bandOf(row.y))??[]),row]);
   }
   // What was read is what the rows cover, and what lies between two that follow each other; not a hole between them.
   const runs=[];
   for(const [from,to,near=1] of [...covered,...now.map(({y,height})=>[y,y+height,height/2])].sort(([a],[b])=>a-b)){
    const last=runs.at(-1);
    if(last&&from<=last[1]+near)last[1]=Math.max(last[1],to);else runs.push([from,to]);
   }
   covered=runs;
   // The numbers are those of all lines of the window.
   const records=marks.flatMap(({foot},at)=>foot===undefined?[at]:[]),lines=marks.flatMap(({foot},at)=>foot!==undefined&&!feet.has(foot)?[at]:[]);
   for(const at of lines){feet.add(marks[at].foot);size++;}
   apart=records.length>0&&fresh.length===records.length;
   return [...fresh.map(at=>records[at]),...lines].sort((a,b)=>a-b);
  }
 });
}
