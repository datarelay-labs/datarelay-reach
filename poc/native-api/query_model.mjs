import {createHash} from 'node:crypto';
// Pure condition compiler. Profiles are supplied by a trusted, version-bound
// discovery adapter; this module neither discovers nor authorizes native APIs.
const plain=v=>v!==null&&typeof v==='object'&&Object.getPrototypeOf(v)===Object.prototype;
const exact=(v,keys)=>plain(v)&&Reflect.ownKeys(v).length===keys.length&&keys.every(k=>{
 const d=Object.getOwnPropertyDescriptor(v,k);return d&&d.enumerable&&Object.hasOwn(d,'value');
});
const integer=(v,min,max)=>Number.isSafeInteger(v)&&v>=min&&v<=max;
const text=(v,max)=>typeof v==='string'&&v.length>0&&Buffer.byteLength(v)<=max&&!/[\x00-\x1f\x7f-\x9f]/u.test(v);
const list=(v,min,max)=>Array.isArray(v)&&integer(v.length,min,max)&&Reflect.ownKeys(v).length===v.length+1&&Array.from({length:v.length},(_,i)=>Object.getOwnPropertyDescriptor(v,String(i))).every(d=>d&&d.enumerable&&Object.hasOwn(d,'value'));
const fail=()=>{throw Error('Unsupported or invalid query contract');};
const scalar=(kind,v)=>kind==='string'?text(v,256):kind==='number'?Number.isFinite(v)&&Math.abs(v)<=Number.MAX_SAFE_INTEGER:typeof v==='boolean';
export function createQueryCompiler(profile){
 if(!exact(profile,['build','evidenceRevision','fields','limits'])||!text(profile.build,256)||!text(profile.evidenceRevision,256)||
    !list(profile.fields,1,4096)||!exact(profile.limits,['branches','leaves'])||!integer(profile.limits.branches,1,128)||!integer(profile.limits.leaves,1,1024))fail();
 const {branches,leaves}=profile.limits,byField=new Map(),definitions=[];
 for(const f of profile.fields){
  const hasCase=plain(f)&&Object.hasOwn(f,'caseSensitive');
  if(!exact(f,['name','kind','nativeType','operators',...(hasCase?['caseSensitive']:[])])||
    (hasCase&&(f.kind!=='string'||typeof f.caseSensitive!=='boolean'))||!text(f.name,256)||!['string','number','boolean'].includes(f.kind)||!text(f.nativeType,64)||!list(f.operators,1,32)||byField.has(f.name))fail();
  const ops=new Map(),nativeOps=new Map(),operators=[];
  for(const o of f.operators){
   if(!exact(o,['id','native','min','max'])||!text(o.id,64)||!text(o.native,64)||!integer(o.min,0,64)||!integer(o.max,o.min,64)||ops.has(o.id)||nativeOps.has(o.native))fail();
   const def=Object.freeze({id:o.id,native:o.native,min:o.min,max:o.max});ops.set(o.id,def);nativeOps.set(o.native,def);operators.push(def);
  }
  const def=Object.freeze({name:f.name,kind:f.kind,nativeType:f.nativeType,operators:Object.freeze(operators),...(hasCase?{caseSensitive:f.caseSensitive}:{})});
  definitions.push(def);byField.set(f.name,{def,ops,nativeOps});
 }
 const revision=createHash('sha256').update(JSON.stringify({build:profile.build,evidenceRevision:profile.evidenceRevision,fields:definitions,limits:{branches,leaves}})).digest('hex');
 function compile(expr,pinned){
  if(pinned!==revision)fail();
  let nodes=0;
  const bounded=groups=>{
   if(groups.length>branches||groups.reduce((n,g)=>n+g.length,0)>leaves)fail();
   return groups;
  };
  function expand(node,depth){
   if(++nodes>2048||depth>16||!plain(node))fail();
   if(exact(node,['field','operator','values'])){
    const f=byField.get(node.field),o=f?.ops.get(node.operator);
    if(!o||!list(node.values,o.min,o.max)||!node.values.every(v=>scalar(f.def.kind,v)))fail();
    const leaf=Object.freeze({field:f.def.name,type:f.def.nativeType,op:o.native,value:Object.freeze([...node.values]),...(Object.hasOwn(f.def,'caseSensitive')?{caseSensitive:f.def.caseSensitive}:{})});
    return [[leaf]];
   }
   const and=exact(node,['all']),or=exact(node,['any']);
   if(!and&&!or)fail();
   const children=node[and?'all':'any'];if(!list(children,1,128))fail();
   let groups=and?[[]]:[];
   for(const child of children){
    const part=expand(child,depth+1);
    if(and){
     if(groups.length*part.length>branches)fail();
     const merged=[];
     for(const a of groups)for(const b of part)merged.push([...a,...b]);
     groups=bounded(merged);
    }else groups=bounded([...groups,...part]);
   }
   return groups;
  }
  const groups=bounded(expand(expr,0));
  return Object.freeze({modifier:'or',conditions:Object.freeze(groups.map(g=>Object.freeze({modifier:'and',conditions:Object.freeze(g)})))});
 }
 // Compare all predicates, preserving operand order and multiplicity. Only
 // boolean branch/leaf order is irrelevant; no inference about unknown forms.
 const canonical=conditions=>JSON.stringify(conditions.conditions.map(branch=>
  JSON.stringify(branch.conditions.map(leaf=>JSON.stringify([leaf.field,leaf.type,leaf.op,leaf.value,...(Object.hasOwn(leaf,'caseSensitive')?[leaf.caseSensitive]:[])])).sort())).sort());
 function decode(observed,pinned){
  if(pinned!==revision)fail();
  if(!exact(observed,['modifier','conditions'])||observed.modifier!=='or'||!list(observed.conditions,1,branches))return null;
  let count=0;
  const groups=[];
  for(const branch of observed.conditions){
   if(!exact(branch,['modifier','conditions'])||branch.modifier!=='and'||!list(branch.conditions,1,leaves))return null;
   count+=branch.conditions.length;
   if(count>leaves)return null;
   const predicates=[];
   for(const leaf of branch.conditions){
    if(!plain(leaf))return null;
    const f=byField.get(leaf.field),o=f?.nativeOps.get(leaf.op);
    const hasCase=!!f&&Object.hasOwn(f.def,'caseSensitive');
    if(!exact(leaf,['field','type','op','value',...(hasCase?['caseSensitive']:[])])||
       (hasCase&&leaf.caseSensitive!==f.def.caseSensitive)||
       !o||leaf.type!==f.def.nativeType||!list(leaf.value,o.min,o.max)||!leaf.value.every(v=>scalar(f.def.kind,v)))return null;
    predicates.push(Object.freeze({field:f.def.name,operator:o.id,values:Object.freeze([...leaf.value])}));
   }
   groups.push(Object.freeze({all:Object.freeze(predicates)}));
  }
  return Object.freeze({any:Object.freeze(groups)});
 }
 function verifyReadback(expr,observed,pinned){
  const expected=compile(expr,pinned);
  const result=status=>Object.freeze({status,revision});
  if(!decode(observed,pinned))return result('unverified');
  return result(canonical(expected)===canonical(observed)?'match':'mismatch');
 }
 return Object.freeze({revision,compile,decode,verifyReadback});
}
