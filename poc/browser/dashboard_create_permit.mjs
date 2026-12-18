// Build the one exact Dashboard POST from validated request fields and the
// native preflight's tenant and visible chart metadata. The browser repeats
// preflight immediately before dispatch. A changed wire body has no permit.
import {randomUUID} from "node:crypto";

const path="/api/custom_objects/dashboard";
const identifier=/^[A-Za-z0-9_-]{1,128}$/u;
const chartText=value=>typeof value==="string"&&value.length>0&&Buffer.byteLength(value)<=256&&
 !/[\x00-\x1f\x7f-\x9f]/u.test(value);

export function createDashboardPermit(gate,generation){
 return async(parameters,run)=>{
  const epoch=generation();
  if(epoch===null)return {status:"AUTH_REQUIRED"};
  const {name,layout="classic"}=parameters,placements=parameters.charts??(parameters.chart?[parameters.chart]:[]);
  const plan=await run(null,null,true);
  if(plan?.status!=="NATIVE_PLAN")return plan;
  if(generation()!==epoch)return {status:"AUTH_REQUIRED"};
  const {tenant,charts}=plan.data??{};
  if(typeof tenant!=="string"||!identifier.test(tenant)||!Array.isArray(charts)||charts.length!==placements.length)
   return {status:"UPSTREAM_ERROR"};
  const id=randomUUID().replaceAll("-","");
  const attached=[];
  for(const [index,placement] of placements.entries()){
   const {id:chartId,...position}=placement;
   const chart=charts[index];
   if(chart?.id!==chartId||!chartText(chart.title)||!chartText(chart.type))return {status:"UPSTREAM_ERROR"};
   attached.push({id:chartId,templateID:chartId,chart_title:chart.title,chart_type:chart.type,type:"custom",...position});
  }
  const data={id,title:name,charts:attached,...(layout==="v2"?{version:"v2"}:{}),
   cust_id:0,description:null,width:1164,height:800,padding:0,custom:attached.length>0,new:false};
  const nativeEffect=randomUUID();
  const revoke=gate.grant({method:"POST",path,body:JSON.stringify({id,name,object_type:"dashboard",cust_id:tenant,data}),nativeEffect});
  try{return await run(nativeEffect,id);}
  finally{revoke();}
 };
}

export function createChartPermit(gate,generation,{counter=false}={}){
 return async({title,text,filter_by_event_status},run)=>{
  const epoch=generation();
  if(epoch===null)return {status:"AUTH_REQUIRED"};
  const plan=await run(null,null,true);
  if(plan?.status!=="NATIVE_PLAN")return plan;
  if(generation()!==epoch)return {status:"AUTH_REQUIRED"};
  const tenant=plan.data?.tenant;
  if(typeof tenant!=="string"||!identifier.test(tenant))return {status:"UPSTREAM_ERROR"};
  const id=(counter?"counter_":"")+randomUUID().replaceAll("-","");
  const data=counter?{chart_type:"counter",config:{
   index:"aella-ser-*",title,isSplit:false,isInline:false,value_field:"doc_count",
   ...(filter_by_event_status?{}:{disableFilters:["event_status"]})
  },aggs:[]}:{chart_type:"text",config:{title,text}};
  const body={id,name:counter?title:"Text Chart",object_type:"chart",cust_id:tenant,data};
  const nativeEffect=randomUUID();
  const revoke=gate.grant({method:"POST",path:"/api/custom_objects/chart",body:JSON.stringify(body),nativeEffect});
  try{return await run(nativeEffect,id);}
  finally{revoke();}
 };
}
