// Shared relay marker and artifact format validation for downloaded files.
const extensions=Object.freeze({"text/plain":".txt","text/csv":".csv","application/json":".json"});
const exact=(v,keys)=>v&&Object.getPrototypeOf(v)===Object.prototype&&Reflect.ownKeys(v).length===keys.length&&keys.every(k=>Object.hasOwn(v,k));
export function validDownloadSpec(spec){
 return exact(spec,["name","mime_type","max_bytes"])&&typeof spec.name==="string"&&
  /^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$/u.test(spec.name)&&!spec.name.includes("..")&&
  typeof spec.mime_type==="string"&&Object.hasOwn(extensions,spec.mime_type)&&spec.name.endsWith(extensions[spec.mime_type])&&
  Number.isSafeInteger(spec.max_bytes)&&spec.max_bytes>0&&spec.max_bytes<=2*1024*1024;
}
export const isDownloadMarker=value=>typeof value==="string"&&value.startsWith("download-");
export function validDownloadBytes(bytes,spec){
 if(!validDownloadSpec(spec)||!Buffer.isBuffer(bytes)||!bytes.length||bytes.length>spec.max_bytes)return false;
 try{
  const text=new TextDecoder("utf-8",{fatal:true}).decode(bytes);
  if(/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]/u.test(text))return false;
  if(spec.mime_type==="application/json")JSON.parse(text);
  return true;
 }catch{return false;}
}
