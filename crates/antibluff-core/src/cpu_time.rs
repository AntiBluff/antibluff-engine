//! CPU-time accounting for one scan: rusage deltas of this process and its reaped children.
//!
//! [`CpuTimeSample::now`] reads cumulative CPU time, [`CpuTimeSample::consumed_since`] turns
//! two readings into the milliseconds a scan consumed. `RUSAGE_SELF` covers every thread of
//! this process (rayon's static-analysis workers included); `RUSAGE_CHILDREN` covers child
//! processes that exited while we waited for them, which is where Ghidra's headless Java
//! lands. The sum is a per-scan estimate: children of concurrent scans in the same process
//! cannot be attributed to one of them, and a child's CPU is only visible after it exits.

/// One cumulative CPU reading (self + reaped children), in milliseconds.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CpuTimeSample {
    self_ms: u64,
    children_ms: u64,
}

impl CpuTimeSample {
    /// The process's cumulative CPU right now.
    pub fn now() -> Self {
        #[cfg(unix)]
        {
            Self {
                self_ms: rusage_ms(libc::RUSAGE_SELF),
                children_ms: rusage_ms(libc::RUSAGE_CHILDREN),
            }
        }
        #[cfg(not(unix))]
        {
            // No rusage port shipped yet: approximate CPU with wall clock. The number stays
            // an upper bound, and scans are CPU-bound far more often than they wait on I/O.
            Self {
                self_ms: wall_ms_now(),
                children_ms: 0,
            }
        }
    }

    /// CPU milliseconds consumed between `earlier` and this sample: this process's threads
    /// plus the child processes that exited in between.
    pub fn consumed_since(self, earlier: Self) -> u64 {
        self.self_ms.saturating_sub(earlier.self_ms)
            + self.children_ms.saturating_sub(earlier.children_ms)
    }
}

/// User + system CPU of one rusage scope, in milliseconds.
#[cfg(unix)]
fn rusage_ms(who: libc::c_int) -> u64 {
    use std::mem::MaybeUninit;
    let mut usage = MaybeUninit::<libc::rusage>::uninit();
    // SAFETY: `getrusage` writes a plain-old-data `rusage` struct at the pointer it is given.
    if unsafe { libc::getrusage(who, usage.as_mut_ptr()) } != 0 {
        return 0;
    }
    // SAFETY: the call succeeded, so the struct is initialized.
    let usage = unsafe { usage.assume_init() };
    tv_to_ms(usage.ru_utime) + tv_to_ms(usage.ru_stime)
}

#[cfg(unix)]
fn tv_to_ms(tv: libc::timeval) -> u64 {
    (tv.tv_sec as u64).saturating_mul(1000) + (tv.tv_usec as u64) / 1000
}

/// Wall-clock milliseconds since the first call, for platforms without a rusage port.
#[cfg(not(unix))]
fn wall_ms_now() -> u64 {
    use std::sync::OnceLock;
    use std::time::Instant;
    static START: OnceLock<Instant> = OnceLock::new();
    START.get_or_init(Instant::now).elapsed().as_millis() as u64
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn consumed_since_counts_a_delta() {
        let before = CpuTimeSample {
            self_ms: 100,
            children_ms: 50,
        };
        let after = CpuTimeSample {
            self_ms: 275,
            children_ms: 250,
        };
        assert_eq!(after.consumed_since(before), 375);
    }

    #[test]
    fn consumed_since_never_underflows() {
        let later_sample = CpuTimeSample {
            self_ms: 10,
            children_ms: 10,
        };
        let earlier_recorded = CpuTimeSample {
            self_ms: 90,
            children_ms: 90,
        };
        assert_eq!(later_sample.consumed_since(earlier_recorded), 0);
    }

    #[cfg(unix)]
    #[test]
    fn now_reads_monotonic_cpu() {
        let first = CpuTimeSample::now();
        // Burn a little CPU so the second reading is strictly larger.
        let mut sink = 0u64;
        for i in 0..3_000_000u64 {
            sink = sink.wrapping_add(i.rotate_left((i % 7) as u32));
        }
        assert!(sink != 42, "keep the loop from being optimized away");
        let second = CpuTimeSample::now();
        assert!(second.self_ms >= first.self_ms);
        assert!(second.children_ms >= first.children_ms);
    }
}
