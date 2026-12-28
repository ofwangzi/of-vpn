//! Live control connections, so that an owner change can cut every one of them (security
//! review round 5, item 2). Platform independent and unit tested; the Windows pipe transport
//! ([`crate::pipe`]) attaches the serving thread's handle and kicks blocked reads with
//! `CancelSynchronousIo`.
//!
//! Protocol: the accept loop [`Conns::add`]s a connection before its serving thread starts and
//! wraps the pipe in [`CutIo`]; the thread drops (closes) its pipe handles and then
//! [`Conns::remove`]s itself. [`Conns::cut_all`] sets every cut flag — each read / write checks
//! it first — and keeps kicking the remaining threads until none is left, so when it returns
//! `true` no handle of the old pipe instances is open any more.

use std::io::{self, BufRead, Read, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

struct Entry<T> {
    id: u64,
    cut: Arc<AtomicBool>,
    attached: Option<T>,
}

pub struct Conns<T> {
    inner: Mutex<(u64, Vec<Entry<T>>)>,
}

impl<T> Default for Conns<T> {
    fn default() -> Self {
        Conns { inner: Mutex::new((0, Vec::new())) }
    }
}

impl<T> Conns<T> {
    /// Registers a new connection: (id, its cut flag).
    pub fn add(&self) -> (u64, Arc<AtomicBool>) {
        let mut g = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        g.0 += 1;
        let id = g.0;
        let cut = Arc::new(AtomicBool::new(false));
        g.1.push(Entry { id, cut: cut.clone(), attached: None });
        (id, cut)
    }

    /// Attaches e.g. the serving thread's handle. Dropped at once (outside the lock) if the
    /// connection is already gone.
    pub fn attach(&self, id: u64, t: T) {
        let displaced = {
            let mut g = self.inner.lock().unwrap_or_else(|p| p.into_inner());
            if let Some(e) = g.1.iter_mut().find(|e| e.id == id) {
                e.attached.replace(t)
            } else {
                Some(t)
            }
        };
        drop(displaced);
    }

    /// Called by the serving thread after it has closed its pipe handles.
    pub fn remove(&self, id: u64) {
        let removed = {
            let mut g = self.inner.lock().unwrap_or_else(|p| p.into_inner());
            g.1.iter().position(|e| e.id == id).map(|i| g.1.remove(i))
        };
        drop(removed); // outside the lock
    }

    pub fn len(&self) -> usize {
        self.inner.lock().unwrap_or_else(|p| p.into_inner()).1.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Cuts every live connection: sets its flag, then calls `kick` on every remaining
    /// attachment (under the lock, so it is still valid) every `step` until all connections are
    /// gone (`true`) or `timeout` passes (`false`).
    pub fn cut_all(&self, kick: impl Fn(&T), step: Duration, timeout: Duration) -> bool {
        self.cut_all_or_stop(kick, step, timeout, || false)
    }

    /// Like [`Self::cut_all`], but also returns `false` promptly if `stop()` becomes true so
    /// service shutdown never stalls behind a long owner-change cut window.
    pub fn cut_all_or_stop(
        &self,
        kick: impl Fn(&T),
        step: Duration,
        timeout: Duration,
        stop: impl Fn() -> bool,
    ) -> bool {
        let deadline = Instant::now() + timeout;
        loop {
            {
                let g = self.inner.lock().unwrap_or_else(|p| p.into_inner());
                if g.1.is_empty() {
                    return true;
                }
                for e in &g.1 {
                    e.cut.store(true, Ordering::SeqCst);
                    if let Some(t) = &e.attached {
                        kick(t);
                    }
                }
            }
            if stop() {
                return false;
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return false;
            }
            std::thread::sleep(step.min(remaining));
        }
    }
}

impl Conns<std::thread::JoinHandle<()>> {
    /// The registration must also disappear on spawn failure or worker unwind.
    pub fn spawn(self: &Arc<Self>, worker: impl FnOnce(Arc<AtomicBool>) + Send + 'static) -> io::Result<()> {
        struct Registration(Arc<Conns<std::thread::JoinHandle<()>>>, u64);
        impl Drop for Registration {
            fn drop(&mut self) {
                self.0.remove(self.1);
            }
        }
        let (id, cut) = self.add();
        let registration = Registration(self.clone(), id);
        let thread = std::thread::Builder::new().spawn(move || {
            let _registration = registration;
            worker(cut);
        })?;
        self.attach(id, thread);
        Ok(())
    }
}

/// A pipe end that fails every read / write once its connection has been cut.
pub struct CutIo<S> {
    inner: S,
    cut: Arc<AtomicBool>,
}

impl<S> CutIo<S> {
    pub fn new(inner: S, cut: Arc<AtomicBool>) -> Self {
        CutIo { inner, cut }
    }

    fn check(&self) -> io::Result<()> {
        if self.cut.load(Ordering::SeqCst) {
            Err(io::Error::new(io::ErrorKind::ConnectionAborted, "connection cut (owner changed)"))
        } else {
            Ok(())
        }
    }
}

impl<S: Read> Read for CutIo<S> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.check()?;
        let n = self.inner.read(buf)?;
        self.check()?;
        Ok(n)
    }
}

// Wrap the BufReader itself, so a cut also invalidates bytes it already prefetched.
impl<S: BufRead> BufRead for CutIo<S> {
    fn fill_buf(&mut self) -> io::Result<&[u8]> {
        self.check()?;
        let bytes = self.inner.fill_buf()?;
        if self.cut.load(Ordering::SeqCst) {
            return Err(io::ErrorKind::ConnectionAborted.into());
        }
        Ok(bytes)
    }

    fn consume(&mut self, amt: usize) {
        self.inner.consume(amt);
    }
}

impl<S: Write> Write for CutIo<S> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.check()?;
        self.inner.write(buf)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.check()?;
        self.inner.flush()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::BufRead;
    use std::sync::atomic::AtomicUsize;

    /// Endless slow reader standing in for a client that keeps its connection open.
    struct Slow;
    impl Read for Slow {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            std::thread::sleep(Duration::from_millis(5));
            buf[0] = b'x';
            Ok(1)
        }
    }

    #[test]
    fn cut_all_ends_every_connection_and_waits_for_them() {
        let conns: Arc<Conns<usize>> = Arc::default();
        let closed = Arc::new(AtomicUsize::new(0));
        for n in 0..3 {
            let (id, cut) = conns.add();
            let (c, done) = (conns.clone(), closed.clone());
            std::thread::spawn(move || {
                {
                    let mut r = io::BufReader::new(CutIo::new(Slow, cut));
                    let mut line = String::new();
                    let _ = r.read_line(&mut line); // never ends on its own
                } // "pipe handles" closed here
                done.fetch_add(1, Ordering::SeqCst);
                c.remove(id);
            });
            conns.attach(id, n);
        }
        assert_eq!(conns.len(), 3);
        let kicked = AtomicUsize::new(0);
        let ok = conns.cut_all(
            |_| {
                kicked.fetch_add(1, Ordering::SeqCst);
            },
            Duration::from_millis(10),
            Duration::from_secs(5),
        );
        assert!(ok, "every connection gone");
        assert!(conns.is_empty());
        assert_eq!(closed.load(Ordering::SeqCst), 3, "each closed its handles before leaving");
        assert!(kicked.load(Ordering::SeqCst) >= 3);
    }

    #[test]
    fn cut_discards_prefetched_and_in_flight_data() {
        let cut = Arc::new(AtomicBool::new(false));
        let mut reader = CutIo::new(io::BufReader::new(&b"one\ntwo\n"[..]), cut.clone());
        assert_eq!(reader.fill_buf().unwrap(), b"one\ntwo\n");
        reader.consume(4);
        cut.store(true, Ordering::SeqCst);
        assert_eq!(reader.fill_buf().unwrap_err().kind(), io::ErrorKind::ConnectionAborted);

        struct CutWhileReading(Arc<AtomicBool>);
        impl Read for CutWhileReading {
            fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                buf[0] = b'x';
                self.0.store(true, Ordering::SeqCst);
                Ok(1)
            }
        }
        let cut = Arc::new(AtomicBool::new(false));
        let mut reader = CutIo::new(io::BufReader::new(CutWhileReading(cut.clone())), cut);
        assert_eq!(reader.fill_buf().unwrap_err().kind(), io::ErrorKind::ConnectionAborted);
    }

    #[test]
    fn a_panicking_kick_cannot_prevent_unregistering_workers() {
        let conns = Conns::default();
        let (id, _) = conns.add();
        conns.attach(id, ());
        let result = std::panic::catch_unwind(|| {
            conns.cut_all(|_| panic!("worker handle failed"), Duration::ZERO, Duration::ZERO);
        });
        assert!(result.is_err());
        conns.remove(id);
        assert!(conns.is_empty());
    }

    #[test]
    fn worker_unwind_does_not_leave_a_permanent_registration() {
        let conns = Arc::new(Conns::default());
        conns.spawn(|_| panic!("worker stopped")).unwrap();
        assert!(conns.cut_all(|_| {}, Duration::from_millis(5), Duration::from_secs(2)));
    }

    #[test]
    fn cut_io_refuses_reads_and_writes_after_cut() {
        let cut = Arc::new(AtomicBool::new(false));
        let mut w = CutIo::new(Vec::new(), cut.clone());
        w.write_all(b"ok").unwrap();
        cut.store(true, Ordering::SeqCst);
        assert_eq!(w.write(b"x").unwrap_err().kind(), io::ErrorKind::ConnectionAborted);
        let mut r = CutIo::new(&b"data"[..], cut);
        assert!(r.read(&mut [0u8; 4]).is_err());
    }

    #[test]
    fn cut_all_times_out_on_a_stuck_connection_and_late_attach_is_dropped() {
        let conns: Conns<u8> = Conns::default();
        let (id, cut) = conns.add();
        assert!(!conns.cut_all(|_| {}, Duration::from_millis(5), Duration::from_millis(30)));
        assert!(cut.load(Ordering::SeqCst));
        conns.remove(id);
        conns.attach(id, 1); // thread already gone: nothing is kept
        assert!(conns.is_empty());
        assert!(conns.cut_all(|_| {}, Duration::from_millis(5), Duration::from_millis(30)));
    }

    #[test]
    fn cut_all_or_stop_exits_promptly_on_shutdown_and_clamps_sleep_to_deadline() {
        let conns: Conns<u8> = Conns::default();
        let (id, cut) = conns.add();
        let start = Instant::now();
        assert!(!conns.cut_all_or_stop(|_| {}, Duration::from_secs(5), Duration::from_secs(30), || true));
        assert!(cut.load(Ordering::SeqCst));
        assert!(start.elapsed() < Duration::from_secs(1), "stop predicate must short-circuit immediately");

        let start = Instant::now();
        assert!(!conns.cut_all(|_| {}, Duration::from_secs(5), Duration::from_millis(25)));
        assert!(start.elapsed() < Duration::from_secs(1), "sleep must clamp to remaining deadline");
        conns.remove(id);
    }
}
