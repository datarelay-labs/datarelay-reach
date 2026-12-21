// Captured AIO 7.0.0 roster, build 1d34e22e. No live session required.
export const aioRoster={data:[
 {cust_name:"root_tenant",cust_id:""},
 {cust_name:"Tenant A",cust_id:"cc29f9c129ef44fc82769fc227243d29"},
 {cust_name:"Sensor 1",cust_id:"8e442869bfbd400182dd1f62377ed53f"},
 {cust_name:"MCP-Test-B",cust_id:"92a075b89d3444ab861c72aca02282d8"},
 {cust_name:"MCP-Test-A",cust_id:"23cc4f8d8a454772a535ccf67cf12ba7"}
]};
const [root,a]=aioRoster.data;
export const invalidRosters=[
 [root,root],[{...root,org_id:"extra"}],[{...root,cust_id:"tenant"}],
 [{...a,cust_id:""}],[{...a,cust_id:null}],[{cust_id:"a"}],[{cust_name:"A"}],
 [{...a,cust_id:"a/b"}],[{...a,cust_id:"a".repeat(129)}],[a,a],
 ...["",null,"\n","a".repeat(257)].map(cust_name=>[{...a,cust_name}])
];
