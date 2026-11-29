use isoc_core_poc::{project, Operation};
use std::{hint::black_box, time::Instant};
fn main() {
    for (size, count) in [(128, 50_000), (65_536, 5_000)] {
        let input = format!(
            r#"{{"data":{{"is_dark_site":1,"extra":"{}"}}}}"#,
            "x".repeat(size)
        );
        for _ in 0..100 {
            black_box(project(Operation::SystemInfo, input.as_bytes()).unwrap());
        }
        let start = Instant::now();
        let mut correct = 0;
        for _ in 0..count {
            if black_box(project(Operation::SystemInfo, black_box(input.as_bytes())).unwrap())
                ["is_dark_site"]
                == true
            {
                correct += 1;
            }
        }
        assert_eq!(correct, count);
        println!(
            "bytes={} iterations={} elapsed_ms={:.3}",
            input.len(),
            count,
            start.elapsed().as_secs_f64() * 1000.0
        );
    }
}
