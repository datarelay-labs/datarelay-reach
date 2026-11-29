use isoc_core_poc::{project, Operation};
use std::{
    hint::black_box,
    sync::{Arc, Barrier},
    thread,
    time::Instant,
};
fn main() {
    let args: Vec<_> = std::env::args().collect();
    let workers: usize = args[1].parse().unwrap();
    let size: usize = args[2].parse().unwrap();
    let count: usize = args[3].parse().unwrap();
    assert!(
        [1, 4, 16].contains(&workers)
            && [128, 65536].contains(&size)
            && count.is_multiple_of(workers)
    );
    let input = Arc::new(format!(
        r#"{{"data":{{"is_dark_site":1,"extra":"{}"}}}}"#,
        "x".repeat(size)
    ));
    let ready = Arc::new(Barrier::new(workers + 1));
    let start = Arc::new(Barrier::new(workers + 1));
    let mut jobs = Vec::new();
    for _ in 0..workers {
        let (input, ready, start) = (input.clone(), ready.clone(), start.clone());
        jobs.push(thread::spawn(move || {
            for _ in 0..100 {
                black_box(project(Operation::SystemInfo, input.as_bytes()).unwrap());
            }
            let mut latencies = Vec::with_capacity(count / workers);
            ready.wait();
            start.wait();
            for _ in 0..count / workers {
                let tick = Instant::now();
                let result =
                    black_box(project(Operation::SystemInfo, black_box(input.as_bytes())).unwrap());
                assert_eq!(result["is_dark_site"], true);
                latencies.push(tick.elapsed().as_nanos() as u64);
            }
            latencies
        }));
    }
    ready.wait();
    let tick = Instant::now();
    start.wait();
    let mut latency: Vec<_> = jobs.into_iter().flat_map(|j| j.join().unwrap()).collect();
    let elapsed = tick.elapsed().as_secs_f64();
    latency.sort_unstable();
    assert_eq!(latency.len(), count);
    let q = |p: usize| latency[(count * p).div_ceil(100) - 1] as f64 / 1000.0;
    println!(
        "{}",
        serde_json::json!({"workers":workers,"bytes":input.len(),"count":count,"wall_ms":elapsed*1000.0,"ops_s":count as f64/elapsed,"p50_us":q(50),"p95_us":q(95),"p99_us":q(99)})
    );
}
