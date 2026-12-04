export function projectReviewedObject(visibleObject){
 return visibleObject?.kind==="case"&&typeof visibleObject.id==="string"?
      {kind:"case",id:visibleObject.id}:visibleObject?.kind==="dashboard"&&typeof visibleObject.id==="string"&&
      ["hub","classic"].includes(visibleObject.view)?{kind:"dashboard",id:visibleObject.id,view:visibleObject.view}:
      visibleObject?.kind==="alert"&&typeof visibleObject.id==="string"&&
      typeof visibleObject.index==="string"?{kind:"alert",id:visibleObject.id,index:visibleObject.index}:null;
}
