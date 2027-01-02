//! The worker protocol deadlines are absolute values of CLOCK_MONOTONIC in
//! milliseconds (`clock: "monotonic-ms"`). Node's `process.hrtime` reads the same
//! kernel clock, so a Rust Core and a Node worker agree on every deadline.

pub fn now_ms() -> u64 {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: `ts` is a valid, writable timespec for the duration of the call.
    let rc = unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts) };
    if rc != 0 {
        return 0;
    }
    (ts.tv_sec as u64) * 1000 + (ts.tv_nsec as u64) / 1_000_000
}

pub const CLOCK_NAME: &str = "monotonic-ms";

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clock_is_monotonic_and_nonzero() {
        let a = now_ms();
        std::thread::sleep(std::time::Duration::from_millis(5));
        let b = now_ms();
        assert!(a > 0);
        assert!(b >= a + 4);
    }
}
