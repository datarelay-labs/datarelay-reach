// Which rows of a table that draws its rows while it is scrolled were given already, and whether that can be told for sure.
//
// A row is known by the number the page gives it; else by its key; else by what stands in it together with where it stands in the
// scrolled content, because two records can read alike. Rows that stand elsewhere than they did mean that the table was ordered anew or
// got new records in between: then rows may have been passed over, and the reading does not call itself complete.

/** Closer to each other than half of the lower one: the same place, measured again. */
const together=(left,right)=>Math.abs(left.y-right.y)<Math.min(left.height,right.height)*0.45;
const middle=values=>values.sort((a,b)=>a-b)[Math.floor(values.length/2)];

/** How many rows two windows share when `now` begins `shift` rows after `before` does, or 0 when they do not agree. */
function shared(before,now,shift){
 let rows=0;
 for(let at=Math.max(0,-shift);at<now.length&&at+shift<before.length;at++,rows++)if(now[at].text!==before[at+shift].text)return 0;
 return rows;
}

export function givenRows(){
 const numbers=new Map(),keys=new Map(),texts=new Map(),covered=[];
 let window=[],size=0,unsure=false;
 const listed=(map,name)=>map.get(name)??[];
 const add=(map,name,row)=>{const rows=map.get(name);if(rows)rows.push(row);else map.set(name,[row]);};
 /** The row that was given for this one, or undefined. */
 const given=row=>{
  if(row.number!==null)return numbers.get(row.number);
  if(row.key!==null){
   const same=listed(keys,row.key);
   // A key with other values at another place is the key of a place in the window, not of a record.
   return same.find(old=>together(old,row))??same.find(old=>old.text===row.text);
  }
  return listed(texts,row.text).find(old=>together(old,row));
 };
 /** A page may place its rows a little off each time. By how much, in this window. */
 function drift(rows){
  const moves=rows.flatMap(row=>{
   const old=row.number!==null?numbers.get(row.number):row.key!==null?listed(keys,row.key).find(({text})=>text===row.text):undefined;
   return old?[old.y-row.y]:[];
  });
  if(moves.length){
   const move=middle(moves);
   // By a row or more: something came or went before them. Numbers say it by themselves.
   if(rows.some(({number})=>number===null)&&Math.abs(move)>=middle(rows.map(({height})=>height)))unsure=true;
   return move;
  }
  const plain=rows.every(({number,key})=>number===null&&key===null);
  if(!plain||!window.length||rows.some(given))return 0;
  // Nothing stands where it stood: either everything is new, or the order of the rows says which ones they are.
  const near=[],far=[];
  for(let shift=1-rows.length;shift<window.length;shift++){
   const count=shared(window,rows,shift),at=Math.max(0,-shift);
   // One row that reads alike is no order. Its window is new as a whole then, which is told as a gap.
   if(count<2)continue;
   const move=window[at+shift].y-rows[at].y;
   (Math.abs(move)<rows[at].height*3?near:far).push({count,move});
  }
  if(near.length>1||far.length)unsure=true;
  return near.length?near.reduce((best,next)=>next.count>best.count?next:best).move:0;
 }
 function look(row,old){
  if(row.number!==null){
   // The same record under another number.
   const before=row.key===null?undefined:listed(keys,row.key).find(({text})=>text===row.text);
   if(before&&before.number!==row.number)unsure=true;
   if(old&&row.key!==null&&old.key!==row.key&&old.text!==row.text)unsure=true;
  }else if(old){if(!together(old,row))unsure=true;}
  // Something new at a place that was read before.
  else if(covered.some(([from,to])=>row.y+row.height/2>from&&row.y+row.height/2<to))unsure=true;
 }
 return Object.freeze({
  get size(){return size;},get unsure(){return unsure;},
  /** Which of the rows of a window are new, by their place in it. `scrolled` is how far the table is scrolled. */
  fresh(marks,scrolled){
   const read=marks.map(({number,key,text,top,height})=>({number,key,text,y:top+scrolled,height:Math.max(1,height)}));
   const by=drift(read),now=read.map(row=>({...row,y:row.y+by})),fresh=[];
   now.forEach((row,at)=>{const old=given(row);look(row,old);if(!old)fresh.push(at);});
   for(const at of fresh){
    const row=now[at];
    size++;
    if(row.number!==null)numbers.set(row.number,row);
    if(row.key!==null)add(keys,row.key,row);
    if(row.number===null&&row.key===null)add(texts,row.text,row);
   }
   if(now.length){
    covered.push([Math.min(...now.map(({y})=>y)),Math.max(...now.map(({y,height})=>y+height))]);
    window=now;
   }
   return fresh;
  }
 });
}
