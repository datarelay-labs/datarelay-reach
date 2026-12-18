// Identity includes Linux's process start tick, so PID reuse cannot subtract
// the old process's CPU from the new process.
export function accountWindow(samples,ticksPerSecond){
  const first=samples[0],last=samples.at(-1);
  const wall_ms=last.at-first.at;
  if(!(wall_ms>0&&ticksPerSecond>0))throw Error("Invalid process measurement window");
  const good=sample=>!sample.values.truncated&&sample.processes.size>0&&
    sample.values.tree_process_count===sample.processes.size;
  const latest=new Map(),exited=new Set();
  const usable=samples.filter(good);
  let previous;
  for(const sample of usable){
    for(const id of previous?.processes.keys()??[])if(!sample.processes.has(id))exited.add(id);
    for(const [id,process] of sample.processes)latest.set(id,process);
    previous=sample;
  }
  let ticks=0;
  if(good(first)&&good(last)){
    for(const [id,process] of latest){
      const initial=first.processes.get(id);
      // An untracked pre-existing process can be reparented into the sampled
      // tree. Its pre-window ticks cannot be charged to this window.
      if(initial||process.start>=first.boot_ticks)ticks+=Math.max(0,process.ticks-(initial?.ticks??0));
      else exited.add(id);
    }
  }
  const cpu_ticks=good(first)&&good(last)?ticks:null;
  const cpu_seconds=cpu_ticks===null?null:cpu_ticks/ticksPerSecond;
  function peak(get){
    const values=usable.map(sample=>get(sample.values)).filter(Number.isFinite);
    return values.length?Math.max(...values):null;
  }
  return {wall_ms,cpu_ticks,cpu_seconds,ticks_per_second:ticksPerSecond,
    start_cpu_ticks:good(first)?first.values.tree_cpu_ticks??null:null,
    end_cpu_ticks:good(last)?last.values.tree_cpu_ticks??null:null,
    average_cores:cpu_seconds===null?null:cpu_seconds/(wall_ms/1000),
    cpu_complete:cpu_ticks!==null&&usable.length===samples.length&&exited.size===0,
    processes_lost_from_tree:exited.size,incomplete_samples:samples.length-usable.length,samples:samples.length,
    peak_pss_bytes:peak(values=>values.tree_pss_bytes),
    peak_process_count:peak(values=>values.tree_process_count),
    peak_descriptor_count:peak(values=>values.node_open_fds+values.tree_descendant_open_fds)};
}
