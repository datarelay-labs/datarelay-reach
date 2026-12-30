//! Live limits shared by working stores, the evidence vault and backup transfers.
use reach_artifact::{Limits, MAX_EVIDENCE_BYTES, MAX_EVIDENCE_ITEMS};
use serde::{Deserialize, Serialize};
use std::path::Path;

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct FileLimits {
 pub file_bytes:u64, pub browser_bytes:u64, pub browser_files:u64,
 pub member_bytes:u64, pub working_bytes:u64, pub kept_files:usize,
 pub kept_bytes:u64, pub kept_hours:u64, pub vault_bytes:u64, pub backups:usize,
}

impl Default for FileLimits {
 fn default()->Self {
 let l=Limits::default();
 Self{file_bytes:l.file,browser_bytes:l.binding,browser_files:l.items,member_bytes:l.member,working_bytes:l.global,
 kept_files:MAX_EVIDENCE_ITEMS,kept_bytes:MAX_EVIDENCE_BYTES,kept_hours:l.pinned_lifetime as u64/3600000,vault_bytes:crate::evidence::VAULT_BYTES,backups:crate::platform::BACKUPS}
 }
}

pub(crate) struct Disk {pub free:u64,pub total:u64}
pub(crate) struct Held {pub working:u64,pub kept:u64}
#[derive(Debug,PartialEq,Eq,Serialize)]
pub(crate) enum Risk { DiskSpace }

impl Disk {
 fn reserve(&self)->u64 {2_000_000_000.max(self.total.div_ceil(20))}
 pub fn fits(&self,bytes:u64)->bool {self.free>=self.reserve().saturating_add(bytes)}
}

pub(crate) fn fits(path:&Path,bytes:u64)->bool{
 crate::platform::free(path).is_some_and(|(free,total)|Disk{free,total}.fits(bytes))
}

impl FileLimits {
 pub fn check(&self,disk:Disk,held:Held)->Result<Vec<Risk>,String>{
 if !(16<<20..=2<<30).contains(&self.file_bytes) || self.browser_files==0 || self.browser_bytes<self.file_bytes || self.member_bytes<self.browser_bytes {
 return Err("Choose a file size from 16 MiB to 2 GiB that fits the browser and person limits.".into());
 }
 if self.member_bytes>self.working_bytes/2 || self.kept_bytes>self.vault_bytes/2 {return Err("Give one person at most half of each server quota.".into());}
 if !(1..=1000).contains(&self.kept_files)||self.kept_bytes==0||!(1..=720).contains(&self.kept_hours)||!(1..=500).contains(&self.backups){return Err("Choose 1 to 1000 kept files, 1 to 720 hours and 1 to 500 backups.".into());}
 let available=(disk.free as u128+held.working as u128+held.kept as u128).min(disk.total as u128).saturating_sub(disk.reserve() as u128);
 let wanted=self.working_bytes as u128+self.vault_bytes as u128;
 if wanted>available{return Err("Leave more free disk space. Reduce the server file quotas.".into());}
 Ok(if wanted*10>available*7{vec![Risk::DiskSpace]}else{vec![]})
 }
}

#[derive(Default)]
pub(crate) struct Files(reach_sync::Mutex<FileLimits>);
impl Files {
 pub fn worker(&self)->serde_json::Value{
 let l=reach_artifact::store::FilePolicy::limits(self);
 serde_json::json!({"file":l.file,"binding":l.binding,"global":l.global,"items":l.items,"relay":l.relay})
 }

 pub fn get(&self)->FileLimits{*self.0.lock().unwrap()}
 pub fn apply(&self,limits:FileLimits){*self.0.lock().unwrap()=limits;}
}
impl reach_artifact::store::FilePolicy for Files {
 fn limits(&self)->Limits{
 let f=self.get();
 Limits{file:f.file_bytes,binding:f.browser_bytes,items:f.browser_files,member:f.member_bytes,global:f.working_bytes,pinned_lifetime:(f.kept_hours*3600000) as i64,relay:Limits::default().relay.max(f.file_bytes),..Default::default()}
 }
 fn kept(&self)->(usize,u64){let f=self.get();(f.kept_files,f.kept_bytes)}
 fn fits(&self,path:&Path,bytes:u64)->bool{fits(path,bytes)}
}

#[test]
fn quotas_leave_a_reserve_and_one_person_cannot_take_more_than_half(){
 let mut l=FileLimits::default();
 let held=||Held{working:0,kept:0};
 let disk=|free|Disk{free,total:60_000_000_000};
 let need=l.working_bytes+l.vault_bytes+3_000_000_000;
 assert!(l.check(disk(need-1),held()).is_err());
 assert_eq!(l.check(disk(need-1),Held{working:1,kept:0}).unwrap(),[Risk::DiskSpace]);
 assert!(l.check(disk(need*2),held()).unwrap().is_empty());
 assert!(!disk(3_000_000_000).fits(1));
 assert!(disk(3_000_000_001).fits(1));
 l.kept_bytes=l.vault_bytes/2+1;
 assert!(l.check(disk(need*2),held()).is_err());
 l.kept_bytes-=1;
 l.member_bytes=l.working_bytes/2+1;
 assert!(l.check(disk(need*2),held()).is_err());
 let mut value=serde_json::to_value(l).unwrap();
 value["typo"]=serde_json::json!(1);
 assert!(serde_json::from_value::<FileLimits>(value).is_err());
}
