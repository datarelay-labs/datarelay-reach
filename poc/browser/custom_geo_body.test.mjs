import assert from "node:assert/strict";
import test from "node:test";
import {customGeoCreateBody,customGeoUpdateBody,dnsTrackingBody,logFilterCreateBody} from "./planned_body_permit.mjs";

const create={ip:"192.0.2.9",latitude:35.5,longitude:139.5,countryName:"Japan",city:"Town"};
const entry={ip:"192.0.2.9",latitude:"35.5",longitude:"139.5",countryName:"Japan",countryCode:"JP",city:"Town",region:"",cust_id:"tenant-a"};
const before={_id:"row-1",org_id:"org-a",cust_id:"tenant-a",ip:"192.0.2.9",latitude:"35.5",longitude:"139.5",
 countryName:"Japan",countryCode:"JP",city:"Town",region:""};
const update={ip:"192.0.2.9",latitude:36.5,longitude:140.5,expected_latitude:35.5,expected_longitude:139.5,
 labels:{countryName:"Sweden"},expected_labels:{countryName:"Japan"}};
const updated={ip:"192.0.2.9",latitude:"36.5",longitude:"140.5",countryName:"Sweden",countryCode:"SE",city:"Town",region:"",cust_id:"tenant-a"};

test("custom geo create accepts only the exact requested entry", () => {
 assert.equal(customGeoCreateBody({upsert:[entry]},create,{before:null}),true);
 for(const changed of [{...entry,latitude:"35.6"},{...entry,countryCode:"SE"},{...entry,extra:"x"},{...entry,cust_id:"a/b"}])
  assert.equal(customGeoCreateBody({upsert:[changed]},create,{before:null}),false);
 assert.equal(customGeoCreateBody({upsert:[entry,entry]},create,{before:null}),false);
 assert.equal(customGeoCreateBody({upsert:[entry],other:1},create,{before:null}),false);
 assert.equal(customGeoCreateBody({upsert:[entry]},create,{before}),false);
 assert.equal(customGeoCreateBody({upsert:[{...entry,countryName:"Nowhere",countryCode:""}]},{...create,countryName:"Nowhere"},{before:null}),false);
});

test("custom geo update preserves the stored row and changes only the requested fields", () => {
 assert.equal(customGeoUpdateBody({upsert:[updated]},update,{before}),true);
 for(const changed of [{...updated,city:"Other"},{...updated,countryCode:"JP"},{...updated,latitude:"36.6"},{...updated,cust_id:"tenant-b"},{...updated,_id:"row-1"}])
  assert.equal(customGeoUpdateBody({upsert:[changed]},update,{before}),false);
 assert.equal(customGeoUpdateBody({upsert:[updated]},{...update,expected_latitude:1},{before}),false);
 assert.equal(customGeoUpdateBody({upsert:[updated]},update,{before:null}),false);
 const {labels,expected_labels,...coordinatesOnly}=update;
 const {countryName,countryCode,...rest}=updated;
 assert.equal(customGeoUpdateBody({upsert:[{...rest,countryName:"Japan",countryCode:"JP"}]},coordinatesOnly,{before}),true);
});

test("dns tracking add keeps stored domains and adds only the requested new ones", () => {
 const before=["known.example"],entry={cust_id:"tenant-a",domains:["known.example","tracked.example"]};
 const input={domains:["tracked.example","known.example"]};
 assert.equal(dnsTrackingBody({upsert:[entry]},input,{before}),true);
 for(const changed of [{...entry,domains:["tracked.example"]},{...entry,domains:["tracked.example","known.example"]},
  {...entry,domains:[...entry.domains,"extra.example"]},{...entry,cust_id:"a/b"},{...entry,extra:1}])
  assert.equal(dnsTrackingBody({upsert:[changed]},input,{before}),false);
 assert.equal(dnsTrackingBody({upsert:[entry,entry]},input,{before}),false);
 assert.equal(dnsTrackingBody({upsert:[{cust_id:"tenant-a",domains:["known.example"]}]},{domains:["known.example"]},{before}),false);
 assert.equal(dnsTrackingBody({upsert:[entry]},input,{before:null}),false);
});

test("log filter creation accepts only the exact serialization of the requested source and rules", () => {
 const input={name:" New filter ",cust_id:"tenant-a",source:{value:"src",label:"Source"},
  rules:[{field:"src_ip",type:"ip",op:"matches",value:["192.0.2.0/24"]},{field:"user",type:"string",op:"exists",value:null}]};
 const content=JSON.stringify({dev_type:"src",dev_type_label:"Source",rules:{
  src_ip:{type:"ip",op:"matches",value:["192.0.2.0/24"]},user:{type:"string",op:"exists",value:""}}});
 const body={name:"New filter",cust_id:"tenant-a",content};
 assert.equal(logFilterCreateBody(body,input),true);
 for(const changed of [{...body,name:"Other"},{...body,cust_id:"tenant-b"},{...body,cust_id:"all-tenants"},
  {...body,extra:1},{name:body.name,cust_id:body.cust_id},
  {...body,content:content.replace("192.0.2.0/24","198.51.100.0/24")},
  {...body,content:content.replace('"op":"exists"','"op":"does not exist"')},
  {...body,content:content.replace('"dev_type":"src"','"dev_type":"other"')},
  {...body,content:content.replace('"value":""','"value":null')},
  {...body,content:JSON.stringify({rules:JSON.parse(content).rules,dev_type:"src",dev_type_label:"Source"})},
  {...body,content:content.slice(0,-1)+',"extra":1}'}])
  assert.equal(logFilterCreateBody(changed,input),false);
 assert.equal(logFilterCreateBody(body,{...input,rules:[...input.rules,input.rules[0]]}),false);
 assert.equal(logFilterCreateBody(body,{...input,rules:[{...input.rules[0],field:"__proto__"}]}),false);
 assert.equal(logFilterCreateBody(body,{...input,source:{value:"src"}}),false);
 const noSource={...input,source:null,rules:[input.rules[0]]};
 assert.equal(logFilterCreateBody({name:"New filter",cust_id:"tenant-a",content:JSON.stringify({dev_type:"",dev_type_label:"",
  rules:{src_ip:{type:"ip",op:"matches",value:["192.0.2.0/24"]}}})},noSource),true);
});
