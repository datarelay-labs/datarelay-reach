// Which rows of a table that draws its rows while it is scrolled were given already. A row that the page gives a number or a key is known
// by it. Any other is known by what stands in it together with where it stands in the scrolled content: two records can read alike.

/** The rows two windows share when `now` begins `shift` rows after `before` does, or null when they do not agree. */
function shared(before,now,shift){
 let rows=0;
 for(let at=Math.max(0,-shift);at<now.length&&at+shift<before.length;at++,rows++)if(now[at].key!==before[at+shift].key)return null;
 return rows||null;
}

export function givenRows(){
 const named=new Set(),placed=new Map();
 let window=[],size=0,unsure=false;
 const byContent=key=>typeof key==="string"&&key.startsWith("[");
 const near=(left,right,apart)=>Math.abs(left-right)<apart;
 const known=({key,y},apart)=>byContent(key)?(placed.get(key)??[]).some(at=>near(at,y,apart)):named.has(key);
 const remember=({key,y})=>{size++;if(byContent(key))placed.set(key,[...(placed.get(key)??[]),y]);else named.add(key);};
 // Less than half of the lowest row: rows that a page places anew by some pixels are the same, and the next one is another.
 const tolerance=rows=>{
  const gaps=rows.slice(1).map((row,at)=>row.y-rows[at].y).filter(gap=>gap>1);
  return gaps.length?Math.min(...gaps)*0.45:8;
 };
 function read(keys,tops,scrolled){
  const now=keys.map((key,at)=>({key,y:tops[at]+scrolled}));
  if(!now.some(({key})=>byContent(key))||!window.length)return now;
  const apart=tolerance(now);
  if(now.some(row=>known(row,apart)))return now;
  // Nothing stands where it stood. Either everything is new, or the page moves its rows with the window: then their order says which
  // ones they are.
  const shifts=[],moved=shift=>{const at=Math.max(0,-shift);return window[at+shift].y-now[at].y;};
  for(let shift=1-now.length;shift<window.length;shift++){
   const rows=shared(window,now,shift);
   if(!rows)continue;
   if(Math.abs(moved(shift))<apart*6)shifts.push(shift);
   // Far from where it stood, one row that reads alike is another one. Several in a row are too many for chance and too far to be sure.
   else if(rows>1)unsure=true;
  }
  if(!shifts.length)return now;
  // More than one way to lay them over each other: rows may be taken for others, so the reading does not call itself complete.
  if(shifts.length>1)unsure=true;
  const shift=shifts.reduce((best,next)=>shared(window,now,next)>shared(window,now,best)?next:best);
  const by=moved(shift);
  return now.map(({key,y})=>({key,y:y+by}));
 }
 const take=(keys,tops,scrolled)=>{
  const now=read(keys,tops,scrolled),apart=tolerance(now),fresh=[];
  now.forEach((row,at)=>{if(!known(row,apart))fresh.push(at);});
  for(const at of fresh)remember(now[at]);
  if(now.length)window=now;
  return fresh;
 };
 return Object.freeze({get size(){return size;},get unsure(){return unsure;},add:take,fresh:take});
}
