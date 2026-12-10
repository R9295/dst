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
}
