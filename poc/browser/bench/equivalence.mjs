import {isDeepStrictEqual} from "node:util";

function controls(observation){
  if(observation.status!=="OK")return null;
  if(!Array.isArray(observation.data?.items))throw Error("Missing observation items");
  // A control that is there twice is two controls: one side that lists it once has missed one.
  return observation.data.items.filter(item=>item.ref&&!item.capture_only)
    .map(item=>JSON.stringify([item.role,item.name??(item.clickable?item.text??"":""),
      item.enabled??item.disabled!==true])).sort();
}

function decision(operation,{status,data}){
  if(operation.startsWith("observe_")){
    return {status,controls:controls({status,data}),scope:data?.reason??null,
      truncated:Boolean(data?.truncated),continued:Boolean(data?.next_cursor)};
  }
  if(operation==="ready")return {status,state:data?.state??null,
    witnesses_confirmed:data?.witnesses_confirmed??null};
  if(operation==="act"||operation==="navigate")return {status,
    expected:data?.outcome_facts?.expected??null,
    outcome:data?.outcome??null,
    outcome_detail:data?.outcome_detail??null};
  return {status};
}

export function assertEquivalent(operation,reach,raw){
  const expected=decision(operation,reach),actual=decision(operation,raw);
  if(!isDeepStrictEqual(expected,actual)){
    const more=(one,other)=>one?.filter((item,at)=>one.slice(0,at+1).filter(same=>same===item).length>(other??[]).filter(same=>same===item).length);
    const diagnostic=operation.startsWith("observe_")?{
      missing:more(expected.controls,actual.controls),
      extra:more(actual.controls,expected.controls),
      reach:{...expected,controls:expected.controls?.length},raw:{...actual,controls:actual.controls?.length}
    }:{reach:expected,raw:actual};
    throw Error("Equivalence mismatch in "+operation+" "+JSON.stringify(diagnostic));
  }
}
