import {test} from "node:test";
import assert from "node:assert/strict";
import {givenRows} from "./given_rows.mjs";

const content=text=>JSON.stringify([text]);
/** Reads a list of `texts` in windows of `shown` rows that move by `by`, as a table of rows of 25 pixels is scrolled. */
function read(texts,{shown=6,by=4,key=content,at=(row,top)=>row*25-top}={}){
 const rows=givenRows(),given=[];
 for(let first=0;;first=Math.min(first+by,texts.length-shown)){
  const window=texts.slice(first,first+shown),top=first*25;
  for(const n of rows.fresh(window.map((text,i)=>key(text,first+i)),window.map((_,i)=>at(first+i,top)),top))given.push(window[n]);
  if(first+shown>=texts.length)return {given,size:rows.size,unsure:rows.unsure};
 }
}
const names=Array.from({length:30},(_,n)=>"Event "+n);
test("each row is given once, by its number or by what stands in it",()=>{
 assert.deepEqual(read(names),{given:names,size:30,unsure:false});
 assert.deepEqual(read(names,{key:(_,n)=>n+1}),{given:names,size:30,unsure:false});
});
test("two records that read alike are two records",()=>{
 const twice=names.map((name,n)=>[3,4,17,29].includes(n)?"Sign-in failed":name);
 assert.deepEqual(read(twice),{given:twice,size:30,unsure:false});
 assert.equal(read(Array(30).fill("Same")).size,30);
});
test("a page whose rows stand still while their text changes gives each row once, and says when it cannot be told",()=>{
 // The rows keep their place in the window, so what is measured is off by up to a row.
 const still={at:(row,top)=>row*25-top+(top/25%3)*12};
 assert.deepEqual(read(names,still),{given:names,size:30,unsure:false});
 const alike=read(names.map((name,n)=>n%2?"Same":"Other"),still);
 assert.equal(alike.size===30||alike.unsure,true,JSON.stringify(alike));
});
test("a window that shares nothing with the one before is new as a whole",()=>{
 const rows=givenRows();
 assert.deepEqual(rows.fresh([content("a"),content("b")],[0,25],0),[0,1]);
 assert.deepEqual(rows.fresh([content("x"),content("y")],[0,25],500),[0,1]);
 assert.equal(rows.unsure,false);
 // Also where one row of it reads like the last one before.
 const jump=givenRows();
 jump.fresh([content("a"),content("Same")],[0,25],0);
 assert.deepEqual(jump.fresh([content("Same"),content("b")],[0,25],500),[0,1]);
 assert.deepEqual(jump.fresh([content("b"),content("c")],[0,25],525),[1]);
});
