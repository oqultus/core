//! Saturated device throughput calibration and raise-only work factors.
use crate::{
    envelope::{VaultError, K_MAX},
    hw::{HardwareStep, SecurityLevel},
};
use std::{
    sync::Arc,
    thread,
    time::{Duration, Instant},
};
use zeroize::Zeroizing;

/// `k = min(level ceiling, K_MAX, max(level floor, ceil(target_ms × max(ops) / 1000)))`, in integer arithmetic. `ops` are saturated
/// hardware steps per second, one value per calibration run (design §3: the highest run counts). An empty
/// slice or only zero rates give the floor.
pub fn calibrated_k(level: SecurityLevel, saturated_ops_per_run: &[u32], target_ms: u32) -> u32 {
    let floor = level.floor();
    let fastest = saturated_ops_per_run.iter().copied().max().unwrap_or(0);
    let wanted = u64::from(target_ms)
        .checked_mul(u64::from(fastest))
        .map(|x| x.div_ceil(1000))
        .unwrap_or(u64::MAX);
    let wanted = u32::try_from(wanted).unwrap_or(u32::MAX);
    wanted.clamp(floor, level.ceiling().min(K_MAX))
}

/// The raise-only rule for one security level: a recalibration never lowers `k`, and the result stays within that
/// level's floor and ceiling (a rotation to a level with a lower ceiling clamps instead of producing an envelope that
/// `wrap` would refuse). Ceilings may only ever be raised in later versions.
pub fn recalibrated_k(level: SecurityLevel, old_k: u32, new_k: u32) -> u32 {
    old_k
        .max(new_k)
        .clamp(level.floor(), level.ceiling().min(K_MAX))
}

/// True when the newly measured saturated rate is more than 25 % above the one `k` was calibrated on.
pub fn needs_recalibration(old_ops: u32, new_ops: u32) -> bool {
    // new > 1.25 × old  ⇔  4 × new > 5 × old, in u64 so neither side can overflow.
    u64::from(new_ops).saturating_mul(4) > u64::from(old_ops).saturating_mul(5)
}

/// Saturated hardware throughput: `threads` (≥ 4) independent data-dependent chains run for `duration`; returns
/// steps per second over all chains (the attacker's best case). Any hardware error ends the run.
pub fn measure_saturated(
    hw: &(dyn HardwareStep + Sync),
    threads: usize,
    duration: Duration,
) -> Result<u32, VaultError> {
    if threads < 4 || duration.is_zero() {
        return Err(VaultError::Malformed);
    }
    // A start gate supports fallible spawning without stranding earlier workers
    // at a barrier if a later spawn fails.
    let gate = Arc::new((std::sync::Mutex::new(None), std::sync::Condvar::new()));
    thread::scope(|scope| {
        let mut workers = Vec::new();
        let mut spawn_error = false;
        for worker in 0..threads {
            let gate = Arc::clone(&gate);
            let result =
                thread::Builder::new().spawn_scoped(scope, move || -> Result<u64, VaultError> {
                    let (lock, wake) = &*gate;
                    let mut state = lock.lock().map_err(|_| VaultError::Hardware)?;
                    while state.is_none() {
                        state = wake.wait(state).map_err(|_| VaultError::Hardware)?;
                    }
                    let Some(Some(start)) = *state else {
                        return Ok(0);
                    };
                    drop(state);
                    let mut h = Zeroizing::new([0; 32]);
                    for (dst, src) in h.iter_mut().zip(worker.to_be_bytes()) {
                        *dst = src;
                    }
                    let mut input = Zeroizing::new([0; 36]);
                    let mut counter = 0u32;
                    let mut count: u64 = 0;
                    while Instant::now().duration_since(start) < duration {
                        counter = counter.wrapping_add(1);
                        for (dst, src) in input
                            .iter_mut()
                            .zip(h.iter().chain(counter.to_be_bytes().iter()))
                        {
                            *dst = *src;
                        }
                        hw.step(&input, &mut h)?;
                        count = count.saturating_add(1);
                    }
                    Ok(count)
                });
            match result {
                Ok(worker) => workers.push(worker),
                Err(_) => {
                    spawn_error = true;
                    break;
                }
            }
        }
        let start = Instant::now();
        let (lock, wake) = &*gate;
        *lock.lock().map_err(|_| VaultError::Hardware)? =
            Some(if spawn_error { None } else { Some(start) });
        wake.notify_all();
        let mut total: u64 = 0;
        let mut error = if spawn_error {
            Some(VaultError::Hardware)
        } else {
            None
        };
        for worker in workers {
            match worker.join() {
                Ok(Ok(count)) => total = total.saturating_add(count),
                Ok(Err(e)) => error = Some(e),
                Err(_) => error = Some(VaultError::Hardware),
            }
        }
        if let Some(error) = error {
            return Err(error);
        }
        // Steps per second in integers: total × 1000 / elapsed milliseconds (at least 1 ms).
        let elapsed_ms = u64::try_from(start.elapsed().as_millis())
            .unwrap_or(u64::MAX)
            .max(1);
        let rate = total
            .saturating_mul(1000)
            .checked_div(elapsed_ms)
            .unwrap_or(0);
        Ok(u32::try_from(rate).unwrap_or(u32::MAX))
    })
}

/// Calibrate using at least one two-second run of four concurrent hardware chains.
pub fn calibrate(
    hw: &(dyn HardwareStep + Sync),
    target_ms: u32,
    runs: usize,
) -> Result<u32, VaultError> {
    calibrate_for(hw, target_ms, runs, Duration::from_secs(2))
}

fn calibrate_for(
    hw: &(dyn HardwareStep + Sync),
    target_ms: u32,
    runs: usize,
    duration: Duration,
) -> Result<u32, VaultError> {
    if runs == 0 {
        return Err(VaultError::Malformed);
    }
    let mut fastest = 0;
    for _ in 0..runs {
        fastest = fastest.max(measure_saturated(hw, 4, duration)?);
    }
    Ok(calibrated_k(hw.level(), &[fastest], target_ms))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::HwError;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[derive(Default)]
    struct Concurrent {
        active: AtomicUsize,
        max: AtomicUsize,
        calls: AtomicUsize,
        fail: bool,
    }
    impl HardwareStep for Concurrent {
        fn alias_id(&self) -> &[u8] {
            b"alias"
        }
        fn level(&self) -> SecurityLevel {
            SecurityLevel::StrongBox
        }
        fn step(&self, _: &[u8; 36], out: &mut [u8; 32]) -> Result<(), HwError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            let active = self.active.fetch_add(1, Ordering::SeqCst) + 1;
            self.max.fetch_max(active, Ordering::SeqCst);
            thread::sleep(Duration::from_millis(2));
            self.active.fetch_sub(1, Ordering::SeqCst);
            out.fill(1);
            if self.fail {
                Err(HwError::Failed)
            } else {
                Ok(())
            }
        }
    }

    #[test]
    fn calibration_runs_concurrent_chains() {
        let hw = Concurrent::default();
        assert_eq!(calibrate(&hw, 100, 0), Err(VaultError::Malformed));
        assert_eq!(hw.calls.load(Ordering::SeqCst), 0);
        let k = calibrate_for(&hw, u32::MAX, 2, Duration::from_millis(50)).unwrap();
        assert_eq!(k, hw.level().ceiling());
        assert!(hw.max.load(Ordering::SeqCst) >= 4);
        assert!(hw.calls.load(Ordering::SeqCst) >= 8);
        let failing = Concurrent {
            fail: true,
            ..Concurrent::default()
        };
        assert_eq!(
            calibrate_for(&failing, 100, 2, Duration::from_millis(50)),
            Err(VaultError::Hardware)
        );
    }
}
