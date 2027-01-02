// Fixed public schemas of the Native API helper tools. They read through the Native API only and carry no Browser UI;
// the adapter validates the same inputs again and owns identity checks and effect policy.
const model=(properties={},required=Object.keys(properties))=>({type:"object",properties,required,additionalProperties:false});
const choice=(...values)=>({type:"string",enum:values});
const text={type:"string",maxLength:256};
const identifier={type:"string",maxLength:128};
const objectId={...identifier,pattern:"^[A-Za-z0-9_-]{1,128}$"};
const epochMs={type:"integer",minimum:0};
const tools=[
 ["inspect_object","Read native fields of a Case, Alert or custom Dashboard by id. Optionally verify a Case Alert or query a saved Dashboard counter.",
   {...model({kind:choice("case","alert","dashboard"),id:objectId,
     index:{type:"string",maxLength:133,pattern:"^aella-[A-Za-z0-9_.-]{1,127}$"},
     alert:model({id:objectId,index:{type:"string",maxLength:133,pattern:"^aella-ser-[a-z0-9_.-]{1,123}$"}}),
     counter:model({chart_id:objectId,start:{...epochMs,maximum:Number.MAX_SAFE_INTEGER},
       end:{...epochMs,minimum:1,maximum:Number.MAX_SAFE_INTEGER},density:{type:"integer",enum:[12,16,24]}},["chart_id","start","end"])},["kind","id"]),
    allOf:[
      {if:{properties:{kind:{const:"alert"}}},then:{required:["index"]},else:{properties:{index:false}}},
      {if:{properties:{kind:{const:"case"}}},else:{properties:{alert:false}}},
      {if:{properties:{kind:{const:"dashboard"}}},else:{properties:{counter:false}}}
    ]}],
 ["search_events","Search events in the current native tenant and return Alert references when available",
   model({start:epochMs,end:epochMs,limit:{type:"integer",minimum:1,maximum:50},
     offset:{type:"integer",minimum:0,maximum:499},min_score:{type:"number",minimum:0,maximum:100}},
     ["start","end","limit","offset"])],
 ["count_events","Count events by UTC minute in the current native tenant over a window of up to one hour",
   model({start:epochMs,end:epochMs,min_score:{type:"number",minimum:0,maximum:100}},["start","end"])],
 ["preview_query","Test a supported saved query in a time window or evaluate an ATH threshold by reading its saved definition and query",
   model({kind:choice("saved_query","ath"),id:identifier,start:epochMs,end:epochMs})],
 ["post_install_audit","Collect native installation readback and optional focused checks for receivers, Syslog, ATH, Alerts, sensors, enrichments or notifications",
   model({inventory:{type:"boolean",default:true},syslog:model({source:text,parser:text,event_type:text,start:epochMs,end:epochMs}),
     ath:model({id:identifier,kind:choice("manual","scheduled"),since:epochMs}),
     alert:model({id:identifier,index:{type:"string",maxLength:133},start:epochMs,end:epochMs}),
     sensor_ids:model({sensor_id:identifier,profile_id:identifier}),private_ip:model({cidr:{type:"string",maxLength:18}}),
     custom_geo:model({ip:{type:"string",maxLength:45}}),receiver:model({id:identifier}),
     notification_settings:{type:"boolean",default:false}},[])]
];
export const nativeHelperTools=Object.freeze(tools.map(([operation,description,inputSchema])=>
 Object.freeze({operation,name:"native_"+operation,description,inputSchema})));
