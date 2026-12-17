use crate::darwin::{self, Entry};
use std::{
    io,
    path::{Path, PathBuf},
    sync::{Arc, Mutex, mpsc},
    thread,
};

type Listing = io::Result<Vec<Entry>>;
type Job = (PathBuf, mpsc::Sender<Listing>);
pub type Pending = mpsc::Receiver<Listing>;

// Workers only read directory records. The caller consumes them in sorted order,
// so hard-link attribution and historical directory totals stay deterministic.
pub struct Pool {
    queue: Option<mpsc::SyncSender<Job>>,
    workers: Vec<thread::JoinHandle<()>>,
}
impl Pool {
    pub fn new(count: usize) -> Self {
        let (tx, rx) = mpsc::sync_channel::<Job>(count.max(1) * 2);
        let rx = Arc::new(Mutex::new(rx));
        let workers = (0..count)
            .map(|_| {
                let rx = Arc::clone(&rx);
                thread::spawn(move || {
                    let mut buf = vec![0; 128 * 1024];
                    loop {
                        let job = rx.lock().unwrap().recv();
                        let Ok((path, reply)) = job else { break };
                        let _ = reply.send(darwin::bulk(&path, &mut buf));
                    }
                })
            })
            .collect();
        Self {
            queue: Some(tx),
            workers,
        }
    }
    pub fn schedule(&self, p: &Path) -> Option<Pending> {
        let (tx, rx) = mpsc::channel();
        self.queue.as_ref()?.try_send((p.to_owned(), tx)).ok()?;
        Some(rx)
    }
    pub fn width(&self) -> usize {
        self.workers.len()
    }
}
impl Drop for Pool {
    fn drop(&mut self) {
        self.queue.take();
        for h in self.workers.drain(..) {
            let _ = h.join();
        }
    }
}
