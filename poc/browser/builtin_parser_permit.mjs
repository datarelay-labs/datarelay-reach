import {randomUUID} from "node:crypto";

const path="/api/connector-dl/api/v1/parsers/bulk";
const identifier=/^[A-Za-z0-9_-]{1,128}$/u;
const exact=(value,keys)=>value&&Object.getPrototypeOf(value)===Object.prototype&&
  Reflect.ownKeys(value).length===keys.length&&keys.every(key=>Object.hasOwn(value,key));
const label=value=>typeof value==="string"&&!!value.trim()&&Buffer.byteLength(value)<=256&&
 !/[\x00-\x1f\x7f-\x9f]/u.test(value);

export function createBuiltinParserPermit(gate,generation){
 return async({id,cust_id},run)=>{
  const epoch=generation();
  if(epoch===null)return {status:"AUTH_REQUIRED"};
  const plan=await run(null,true);
  if(plan?.status!=="NATIVE_PLAN")return plan;
  const body=plan.data?.body,row=Array.isArray(body)&&body.length===1?body[0]:null;
  if(!exact(row,["parser_id","data"])||row.parser_id!==id||!identifier.test(id)||
     !exact(row.data,["org_id","cust_id","type","mode","parser_name","version","status"]))return {status:"UPSTREAM_ERROR"};
  const parser=row.data;
  if(typeof parser.org_id!=="string"||!identifier.test(parser.org_id)||typeof cust_id!=="string"||
     !identifier.test(cust_id)||cust_id==="all-tenants"||parser.cust_id!==cust_id||parser.type!=="built-in"||
     !["legacy","modular"].includes(parser.mode)||!label(parser.parser_name)||!label(parser.version)||
     parser.status!=="active")return {status:"UPSTREAM_ERROR"};
  if(generation()!==epoch)return {status:"AUTH_REQUIRED"};
  const search="?"+new URLSearchParams({org_id:parser.org_id,cust_id});
  const nativeEffect=randomUUID();
  const revoke=gate.grant({method:"PUT",path,search,body:JSON.stringify(body),nativeEffect});
  try{return await run(nativeEffect,false);}
  finally{revoke();}
 };
}
