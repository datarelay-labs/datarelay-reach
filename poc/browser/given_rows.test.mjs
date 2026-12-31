import {test} from "node:test";
import assert from "node:assert/strict";
import {givenRows} from "./given_rows.mjs";

/** Reads records in windows of `shown` rows that move by `by`, as a table is scrolled. `mark` says what the page gives of a row. */
function read(records,{shown=6,by=4,heights=()=>25,mark=()=>({}),off=()=>0,later=records}={}){
 const rows=givenRows(),given=[],tops=[0];
 records.forEach((_,n)=>tops.push(tops[n]+heights(n)));
 for(let first=0,turn=0;;first=Math.min(first+by,records.length-shown),turn++){
  const list=turn?later:records,top=tops[first];
  const window=list.slice(first,first+shown).map((text,i)=>({number:null,key:null,cells:[text],top:tops[first+i]-top+off(turn),height:heights(first+i),...mark(text,first+i)}));
  for(const n of rows.fresh(window,top))given.push(window[n].cells[0]);
  if(first+shown>=records.length)return {given,size:rows.size,unsure:rows.unsure};
 }
}
const names=Array.from({length:30},(_,n)=>"Event "+n),numbered=(_,n)=>({number:String(n+1)}),keyed=text=>({key:text}),both=(text,n)=>({number:String(n+1),key:text});
const whole=records=>({given:records,size:records.length,unsure:false});
test("each row is given once, by its number, its key or what stands in it",()=>{
 for(const mark of [undefined,numbered,keyed,both])assert.deepEqual(read(names,{mark}),whole(names));
 // The key of a place in the window, which goes from one record to the next.
 assert.deepEqual(read(names,{mark:(_,n)=>({key:"slot "+n%7})}),whole(names));
});
test("two records that read alike are two records, however high their rows are",()=>{
 const twice=names.map((name,n)=>[3,4,5,6,17,29].includes(n)?"Sign-in failed":name);
 for(const heights of [undefined,n=>n%2?100:20,n=>[20,100,33][n%3]])
  for(const mark of [undefined,numbered])assert.deepEqual(read(twice,{heights,mark}),whole(twice));
 assert.deepEqual(read(Array(30).fill("Same")),whole(Array(30).fill("Same")));
 // The one before the edge of a window is low and the one after it high; and a whole group that comes again.
 const rows=givenRows(),row=(text,top,height)=>({number:null,key:null,cells:[text],top,height});
 rows.fresh([row("a",0,100),row("Same",100,20)],0);
 assert.deepEqual(rows.fresh([row("Same",0,100),row("b",100,100),row("c",200,100)],120),[0,1,2]);
 const groups=givenRows();
 groups.fresh([row("A",0,100),row("B",100,20)],0);
 assert.deepEqual(groups.fresh([row("A",0,100),row("B",100,20),row("C",120,25)],120),[0,1,2]);
 assert.equal(groups.unsure,false);
});
test("a value that changes by itself makes no new row",()=>{
 const rows=givenRows(),at=clock=>["a","b","c"].map((name,n)=>({number:null,key:null,cells:[name,"open",clock],top:n*25,height:25}));
 assert.deepEqual(rows.fresh(at("00:59"),0),[0,1,2]);
 assert.deepEqual([rows.fresh(at("01:00"),0),rows.unsure,rows.known_by],[[],false,"place"]);
 // Another record at the same place is not a changed value.
 assert.deepEqual(rows.fresh([{number:null,key:null,cells:["x","closed","01:00"],top:0,height:25}],0),[]);
 assert.equal(rows.unsure,true);
});
test("a page that places its rows a little off each time gives each row once, and says when that cannot be told",()=>{
 const off=turn=>turn%3*12;
 for(const mark of [numbered,keyed])assert.deepEqual(read(names,{off,mark}),whole(names));
 // Without either there is only the place: no row is given twice, and what is off is said.
 const placed=read(names,{off});
 assert.deepEqual([placed.unsure,new Set(placed.given).size],[true,placed.given.length]);
});
test("a table that is ordered anew while it is read is never called whole",()=>{
 const later=[...names.slice(26),...names.slice(0,26)];
 for(const mark of [undefined,keyed,both])assert.equal(read(names,{mark,later}).unsure,true);
 // Six records, the first window with four of them, and one that comes to the front meanwhile.
 for(const mark of [keyed,both])assert.equal(read([..."ABCDEF"],{shown:4,by:2,mark,later:[..."EBCDAF"]}).unsure,true);
});
test("the totals at the foot of a table are given once, and hide neither a hole nor a gap",()=>{
 const row=(text,top)=>({number:null,key:null,cells:[text],top,height:25}),foot=top=>({...row("Total",top),foot:0}),rows=givenRows();
 // At the end of the whole table, far below what is drawn.
 assert.deepEqual(rows.fresh([row("a",0),row("b",25),foot(175)],0),[0,1,2]);
 assert.deepEqual(rows.fresh([row("b",0),row("c",25),foot(150)],25),[1]);
 assert.deepEqual([rows.unsure,rows.apart,rows.size],[false,false,4]);
 // Held at the bottom of what is in view.
 assert.deepEqual(rows.fresh([row("e",0),row("f",25),foot(50)],100),[0,1]);
 assert.deepEqual([rows.unsure,rows.apart],[false,true]);
});
test("a window that shares nothing with the one before is new as a whole",()=>{
 const row=(text,top)=>({number:null,key:null,cells:[text],top,height:25}),rows=givenRows();
 rows.fresh([row("a",0),row("Same",25)],0);
 assert.deepEqual(rows.fresh([row("Same",0),row("b",25)],500),[0,1]);
 assert.deepEqual(rows.fresh([row("b",0),row("c",25)],525),[1]);
 assert.equal(rows.unsure,false);
});
