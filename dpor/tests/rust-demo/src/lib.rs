//! Small concurrent tests for the DPOR explorer.
#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};
    use std::thread;

    /// Two atomic increments: both orders are equivalent, but the final load is checked.
    #[test]
    fn atomic_counter() {
        let hits = Arc::new(AtomicUsize::new(0));
        let hs: Vec<_> = (0..2)
            .map(|_| {
                let hits = hits.clone();
                thread::spawn(move || {
                    hits.fetch_add(1, Ordering::SeqCst);
                })
            })
            .collect();
        for h in hs {
            h.join().unwrap();
        }
        assert_eq!(hits.load(Ordering::SeqCst), 2);
    }

    /// A load-then-store "increment" on an atomic: loses an update in some interleavings.
    #[test]
    fn lost_update() {
        let v = Arc::new(AtomicUsize::new(0));
        let hs: Vec<_> = (0..2)
            .map(|_| {
                let v = v.clone();
                thread::spawn(move || {
                    let x = v.load(Ordering::SeqCst);
                    v.store(x + 1, Ordering::SeqCst);
                })
            })
            .collect();
        for h in hs {
            h.join().unwrap();
        }
        assert_eq!(v.load(Ordering::SeqCst), 2);
    }

    /// Two threads add to a counter under a Mutex.
    #[test]
    fn mutex_counter() {
        let total = Arc::new(Mutex::new(0u64));
        let hs: Vec<_> = (1..=2)
            .map(|i| {
                let total = total.clone();
                thread::spawn(move || {
                    *total.lock().unwrap() += i;
                })
            })
            .collect();
        for h in hs {
            h.join().unwrap();
        }
        assert_eq!(*total.lock().unwrap(), 3);
    }

    /// A flag guarded by a Mutex and signalled through a Condvar.
    #[test]
    fn condvar_handoff() {
        use std::sync::Condvar;
        let pair = Arc::new((Mutex::new(false), Condvar::new()));
        let p2 = pair.clone();
        let h = thread::spawn(move || {
            let (m, cv) = &*p2;
            *m.lock().unwrap() = true;
            cv.notify_one();
        });
        let (m, cv) = &*pair;
        let mut ready = m.lock().unwrap();
        while !*ready {
            ready = cv.wait(ready).unwrap();
        }
        drop(ready);
        h.join().unwrap();
    }

    /// One writer and one reader on an RwLock.
    #[test]
    fn rwlock_reader_writer() {
        use std::sync::RwLock;
        let v = Arc::new(RwLock::new(0u32));
        let w = {
            let v = v.clone();
            thread::spawn(move || {
                *v.write().unwrap() = 7;
            })
        };
        let seen = *v.read().unwrap();
        assert!(seen == 0 || seen == 7);
        w.join().unwrap();
        assert_eq!(*v.read().unwrap(), 7);
    }

    /// A value sent over an mpsc channel arrives.
    #[test]
    fn channel_send_recv() {
        use std::sync::mpsc;
        let (tx, rx) = mpsc::channel::<u32>();
        let h = thread::spawn(move || {
            tx.send(41).unwrap();
        });
        assert_eq!(rx.recv().unwrap(), 41);
        h.join().unwrap();
    }

    /// park() returns after unpark(), whichever happens first.
    #[test]
    fn park_unpark() {
        let flag = Arc::new(AtomicUsize::new(0));
        let f2 = flag.clone();
        let h = thread::spawn(move || {
            while f2.load(Ordering::SeqCst) == 0 {
                thread::park();
            }
        });
        flag.store(1, Ordering::SeqCst);
        h.thread().unpark();
        h.join().unwrap();
    }

    /// Scoped threads borrowing an atomic that lives on the parent's stack.
    #[test]
    fn scoped_threads() {
        let hits = AtomicUsize::new(0);
        thread::scope(|s| {
            s.spawn(|| {
                hits.fetch_add(1, Ordering::SeqCst);
            });
            s.spawn(|| {
                hits.fetch_add(1, Ordering::SeqCst);
            });
        });
        assert_eq!(hits.load(Ordering::SeqCst), 2);
    }

    /// Two threads race to run a Once; the initialiser runs exactly once.
    #[test]
    fn once_runs_once() {
        use std::sync::Once;
        static INIT: Once = Once::new();
        static RUNS: AtomicUsize = AtomicUsize::new(0);
        let hs: Vec<_> = (0..2)
            .map(|_| {
                thread::spawn(|| {
                    INIT.call_once(|| {
                        RUNS.fetch_add(1, Ordering::SeqCst);
                    });
                })
            })
            .collect();
        for h in hs {
            h.join().unwrap();
        }
        assert_eq!(RUNS.load(Ordering::SeqCst), 1);
    }

    /// Two locks taken in opposite orders: deadlocks in some interleavings.
    #[test]
    fn lock_order_deadlock() {
        let a = Arc::new(Mutex::new(0));
        let b = Arc::new(Mutex::new(0));
        let (a2, b2) = (a.clone(), b.clone());
        let h = thread::spawn(move || {
            let _gb = b2.lock().unwrap();
            let _ga = a2.lock().unwrap();
        });
        {
            let _ga = a.lock().unwrap();
            let _gb = b.lock().unwrap();
        }
        h.join().unwrap();
    }
}
