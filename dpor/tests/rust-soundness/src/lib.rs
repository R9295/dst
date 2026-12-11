//! Soundness regression tests for Rust DPOR instrumentation and runtime.
#[cfg(test)]
mod tests {
    use std::cell::{Cell, UnsafeCell};
    use std::sync::atomic::{fence, AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};
    use std::thread;

    #[test]
    fn result_ok() -> Result<(), String> {
        Ok(())
    }

    #[test]
    fn result_err() -> Result<(), String> {
        Err("expected failure".to_string())
    }

    #[test]
    #[ignore]
    fn ignored_test() {
        panic!("ignored test ran");
    }

    #[test]
    #[should_panic]
    fn should_panic_ok() {
        panic!("any panic");
    }

    #[test]
    #[should_panic]
    fn should_panic_missing() {
        let _ = 1 + 1;
    }

    #[test]
    #[should_panic(expected = "boom")]
    fn should_panic_expected_ok() {
        panic!("big boom happened");
    }

    #[test]
    #[should_panic(expected = "boom")]
    fn should_panic_expected_mismatch() {
        panic!("different panic message");
    }

    /// Child fiber must run thread_local! Drop destructors on thread exit.
    #[test]
    fn tls_drop_runs_on_child() {
        static DROPS: AtomicUsize = AtomicUsize::new(0);
        struct Guard(usize);
        impl Drop for Guard {
            fn drop(&mut self) {
                DROPS.fetch_add(self.0, Ordering::SeqCst);
            }
        }
        thread_local! {
            static G: Cell<Option<Guard>> = const { Cell::new(None) };
        }
        let h = thread::spawn(|| {
            G.set(Some(Guard(7)));
        });
        h.join().unwrap();
        assert_eq!(DROPS.load(Ordering::SeqCst), 7);
    }

    /// Two lock/unlock pairs on the same Mutex in one function (lowerRustMutexes dominance).
    #[test]
    fn double_lock_same_mutex() {
        let m = Arc::new(Mutex::new(0u64));
        let m2 = m.clone();
        let h = thread::spawn(move || {
            {
                *m2.lock().unwrap() += 1;
            }
            {
                *m2.lock().unwrap() += 2;
            }
        });
        {
            *m.lock().unwrap() += 4;
        }
        {
            *m.lock().unwrap() += 8;
        }
        h.join().unwrap();
        assert_eq!(*m.lock().unwrap(), 15);
    }

    /// Unsynchronized non-atomic writes through UnsafeCell must be caught as a data race.
    #[test]
    fn unsafe_cell_data_race() {
        struct Shared(UnsafeCell<usize>);
        unsafe impl Sync for Shared {}
        let s = Arc::new(Shared(UnsafeCell::new(0)));
        let s2 = s.clone();
        let h = thread::spawn(move || unsafe {
            *s2.0.get() = 1;
        });
        unsafe {
            *s.0.get() = 2;
        }
        h.join().unwrap();
    }

    /// SeqCst fences prevent store buffering under TSO.
    #[test]
    fn fence_sb_tso() {
        let x = Arc::new(AtomicUsize::new(0));
        let y = Arc::new(AtomicUsize::new(0));
        let (x2, y2) = (x.clone(), y.clone());
        let h = thread::spawn(move || {
            x2.store(1, Ordering::Relaxed);
            fence(Ordering::SeqCst);
            y2.load(Ordering::Relaxed)
        });
        y.store(1, Ordering::Relaxed);
        fence(Ordering::SeqCst);
        let r0 = x.load(Ordering::Relaxed);
        let r1 = h.join().unwrap();
        assert!(!(r0 == 0 && r1 == 0));
    }
}
