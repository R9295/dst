//! Concurrent tests against parking_lot, crossbeam and tokio for the DPOR explorer.
#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    use std::thread;

    #[test]
    fn pl_mutex_counter() {
        let total = Arc::new(parking_lot::Mutex::new(0u64));
        let hs: Vec<_> = (1..=2)
            .map(|i| {
                let total = total.clone();
                thread::spawn(move || {
                    *total.lock() += i;
                })
            })
            .collect();
        for h in hs {
            h.join().unwrap();
        }
        assert_eq!(*total.lock(), 3);
    }

    #[test]
    fn pl_rwlock() {
        let v = Arc::new(parking_lot::RwLock::new(0u32));
        let w = {
            let v = v.clone();
            thread::spawn(move || {
                *v.write() = 7;
            })
        };
        let seen = *v.read();
        assert!(seen == 0 || seen == 7);
        w.join().unwrap();
        assert_eq!(*v.read(), 7);
    }

    #[test]
    fn pl_condvar() {
        let pair = Arc::new((parking_lot::Mutex::new(false), parking_lot::Condvar::new()));
        let p2 = pair.clone();
        let h = thread::spawn(move || {
            *p2.0.lock() = true;
            p2.1.notify_one();
        });
        let mut ready = pair.0.lock();
        while !*ready {
            pair.1.wait(&mut ready);
        }
        drop(ready);
        h.join().unwrap();
    }

    #[test]
    fn cb_channel() {
        let (tx, rx) = crossbeam::channel::unbounded::<u32>();
        let h = thread::spawn(move || {
            tx.send(41).unwrap();
        });
        assert_eq!(rx.recv().unwrap(), 41);
        h.join().unwrap();
    }

    #[test]
    fn cb_bounded_channel() {
        let (tx, rx) = crossbeam::channel::bounded::<u32>(1);
        let h = thread::spawn(move || {
            tx.send(1).unwrap();
            tx.send(2).unwrap();
        });
        assert_eq!(rx.recv().unwrap(), 1);
        assert_eq!(rx.recv().unwrap(), 2);
        h.join().unwrap();
    }

    #[test]
    fn cb_scope() {
        let hits = AtomicUsize::new(0);
        crossbeam::scope(|s| {
            s.spawn(|_| {
                hits.fetch_add(1, Ordering::SeqCst);
            });
            hits.fetch_add(1, Ordering::SeqCst);
        })
        .unwrap();
        assert_eq!(hits.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn cb_queue() {
        let q = Arc::new(crossbeam::queue::SegQueue::new());
        let q2 = q.clone();
        let h = thread::spawn(move || {
            q2.push(1u32);
        });
        q.push(2u32);
        h.join().unwrap();
        let mut got = vec![q.pop().unwrap(), q.pop().unwrap()];
        got.sort();
        assert_eq!(got, vec![1, 2]);
    }

    #[test]
    fn tokio_current_thread() {
        let rt = tokio::runtime::Builder::new_current_thread().build().unwrap();
        let v = rt.block_on(async {
            let (tx, rx) = tokio::sync::oneshot::channel::<u32>();
            tokio::spawn(async move {
                tx.send(5).unwrap();
            });
            rx.await.unwrap()
        });
        assert_eq!(v, 5);
    }

    #[test]
    fn tokio_mutex_with_thread() {
        let rt = tokio::runtime::Builder::new_current_thread().build().unwrap();
        let m = Arc::new(tokio::sync::Mutex::new(0u32));
        let m2 = m.clone();
        let h = thread::spawn(move || {
            *m2.blocking_lock() += 1;
        });
        rt.block_on(async {
            *m.lock().await += 1;
        });
        h.join().unwrap();
        assert_eq!(*m.blocking_lock(), 2);
    }

    #[test]
    fn tokio_multi_thread() {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .build()
            .unwrap();
        let hits = Arc::new(AtomicUsize::new(0));
        let h2 = hits.clone();
        rt.block_on(async move {
            tokio::spawn(async move {
                h2.fetch_add(1, Ordering::SeqCst);
            })
            .await
            .unwrap();
        });
        assert_eq!(hits.load(Ordering::SeqCst), 1);
    }

    /// rayon::join on a one-worker pool: both closures run and the results come back.
    #[test]
    fn rayon_join() {
        let pool = rayon::ThreadPoolBuilder::new().num_threads(1).build().unwrap();
        let hits = AtomicUsize::new(0);
        let (a, b) = pool.install(|| {
            rayon::join(
                || hits.fetch_add(1, Ordering::SeqCst),
                || hits.fetch_add(1, Ordering::SeqCst),
            )
        });
        assert_eq!(a + b, 1);
        assert_eq!(hits.load(Ordering::SeqCst), 2);
    }

    /// A parallel sum on a two-worker pool.
    #[test]
    fn rayon_par_iter() {
        use rayon::prelude::*;
        let pool = rayon::ThreadPoolBuilder::new().num_threads(2).build().unwrap();
        let sum: u32 = pool.install(|| [1u32, 2, 3, 4].par_iter().sum());
        assert_eq!(sum, 10);
    }

    // ---- patterns and primitives used throughout agave ------------------------------

    /// The standard agave service loop: poll a channel with a timeout until told to exit.
    #[test]
    fn service_loop_recv_timeout() {
        use std::sync::atomic::AtomicBool;
        use std::time::Duration;
        let exit = Arc::new(AtomicBool::new(false));
        let handled = Arc::new(AtomicUsize::new(0));
        let (tx, rx) = crossbeam::channel::unbounded::<u32>();
        let h = {
            let (exit, handled) = (exit.clone(), handled.clone());
            thread::Builder::new()
                .name("solSvcLoop".to_string())
                .spawn(move || loop {
                    if exit.load(Ordering::Relaxed) {
                        break;
                    }
                    match rx.recv_timeout(Duration::from_millis(100)) {
                        Ok(v) => {
                            handled.fetch_add(v as usize, Ordering::Relaxed);
                        }
                        Err(crossbeam::channel::RecvTimeoutError::Timeout) => {}
                        Err(crossbeam::channel::RecvTimeoutError::Disconnected) => break,
                    }
                })
                .unwrap()
        };
        tx.send(3).unwrap();
        exit.store(true, Ordering::Relaxed);
        h.join().unwrap();
        let n = handled.load(Ordering::Relaxed);
        assert!(n == 0 || n == 3);
    }

    /// A worker that sleeps between checks of an exit flag.
    #[test]
    fn sleep_poll_exit_flag() {
        use std::sync::atomic::AtomicBool;
        use std::time::Duration;
        let exit = Arc::new(AtomicBool::new(false));
        let e2 = exit.clone();
        let h = thread::spawn(move || {
            while !e2.load(Ordering::Relaxed) {
                thread::sleep(Duration::from_millis(10));
            }
        });
        exit.store(true, Ordering::Relaxed);
        h.join().unwrap();
    }

    #[test]
    fn condvar_wait_timeout() {
        use std::sync::{Condvar, Mutex};
        use std::time::Duration;
        let pair = Arc::new((Mutex::new(false), Condvar::new()));
        let p2 = pair.clone();
        let h = thread::spawn(move || {
            *p2.0.lock().unwrap() = true;
            p2.1.notify_all();
        });
        let mut ready = pair.0.lock().unwrap();
        while !*ready {
            ready = pair.1.wait_timeout(ready, Duration::from_millis(50)).unwrap().0;
        }
        drop(ready);
        h.join().unwrap();
    }

    #[test]
    fn cb_try_recv_and_select() {
        let (tx1, rx1) = crossbeam::channel::unbounded::<u32>();
        let (tx2, rx2) = crossbeam::channel::unbounded::<u32>();
        assert!(rx1.try_recv().is_err());
        // Keep both channels connected: a disconnected receiver is "ready" for select!
        // and yields an error (the explorer found this in the first version of this test).
        let keep = (tx1.clone(), tx2.clone());
        let h = thread::spawn(move || {
            tx1.send(1).unwrap();
            tx2.send(2).unwrap();
        });
        let mut sum = 0;
        for _ in 0..2 {
            crossbeam::channel::select! {
                recv(rx1) -> v => sum += v.unwrap(),
                recv(rx2) -> v => sum += v.unwrap(),
            }
        }
        h.join().unwrap();
        drop(keep);
        assert_eq!(sum, 3);
    }

    #[test]
    fn once_lock_and_lazy_lock() {
        use std::sync::{LazyLock, OnceLock};
        static CELL: OnceLock<u32> = OnceLock::new();
        static LAZY: LazyLock<u32> = LazyLock::new(|| 9);
        let h = thread::spawn(|| *CELL.get_or_init(|| 1) + *LAZY);
        let mine = *CELL.get_or_init(|| 2) + *LAZY;
        let theirs = h.join().unwrap();
        assert_eq!(mine, theirs);
    }

    #[test]
    fn barrier_start_line() {
        use std::sync::Barrier;
        let barrier = Arc::new(Barrier::new(2));
        let hits = Arc::new(AtomicUsize::new(0));
        let (b2, h2) = (barrier.clone(), hits.clone());
        let h = thread::spawn(move || {
            b2.wait();
            h2.fetch_add(1, Ordering::SeqCst);
        });
        barrier.wait();
        hits.fetch_add(1, Ordering::SeqCst);
        h.join().unwrap();
        assert_eq!(hits.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn std_rwlock_two_writers() {
        use std::sync::RwLock;
        let v = Arc::new(RwLock::new(0u64));
        let hs: Vec<_> = (1..=2)
            .map(|i| {
                let v = v.clone();
                thread::spawn(move || {
                    *v.write().unwrap() += i;
                })
            })
            .collect();
        for h in hs {
            h.join().unwrap();
        }
        assert_eq!(*v.read().unwrap(), 3);
    }

    #[test]
    fn dashmap_insert_get() {
        let m = Arc::new(dashmap::DashMap::<u32, u32>::with_shard_amount(2));
        let m2 = m.clone();
        let h = thread::spawn(move || {
            m2.insert(1, 10);
        });
        m.insert(2, 20);
        *m.entry(1).or_insert(0) += 1;
        h.join().unwrap();
        let v = *m.get(&1).unwrap();
        assert!(v == 10 || v == 11);
        assert_eq!(m.len(), 2);
    }

    #[test]
    fn arc_swap_store_load() {
        let s = Arc::new(arc_swap::ArcSwap::from_pointee(1u32));
        let s2 = s.clone();
        let h = thread::spawn(move || {
            s2.store(Arc::new(2));
        });
        let seen = **s.load();
        assert!(seen == 1 || seen == 2);
        h.join().unwrap();
        assert_eq!(**s.load(), 2);
    }

    #[test]
    fn atomic_fetch_update_max() {
        use std::sync::atomic::AtomicU64;
        let hi = Arc::new(AtomicU64::new(0));
        let hs: Vec<_> = [5u64, 9]
            .into_iter()
            .map(|x| {
                let hi = hi.clone();
                thread::spawn(move || {
                    hi.fetch_max(x, Ordering::AcqRel);
                    let _ = hi.fetch_update(Ordering::AcqRel, Ordering::Acquire, |v| Some(v + 1));
                })
            })
            .collect();
        for h in hs {
            h.join().unwrap();
        }
        // 11 unless one thread finishes before the other starts with the smaller value
        // first: max(0,5)+1 = 6, max(6,9)+1 = 10 (found by the explorer).
        let v = hi.load(Ordering::Acquire);
        assert!(v == 10 || v == 11, "{v}");
    }
}
