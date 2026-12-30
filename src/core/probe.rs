use std::net::{TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant, SystemTime};

/// Result of the most recent connectivity probe.
#[derive(Clone, Debug, Default)]
pub struct ProbeState {
    pub up: Option<bool>,
    pub rtt_ms: Option<f32>,
    pub dns_ms: Option<f32>,
    pub checked: Option<SystemTime>,
    pub error: Option<String>,
}

/// Periodically verifies outbound connectivity and DNS resolution so the
/// dashboard reports something it actually measured.
pub struct NetProbe {
    state: Arc<Mutex<ProbeState>>,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl NetProbe {
    pub fn spawn(interval: Duration, repaint: Arc<dyn Fn() + Send + Sync>) -> Self {
        let state = Arc::new(Mutex::new(ProbeState::default()));
        let stop = Arc::new(AtomicBool::new(false));
        let thread = {
            let state = Arc::clone(&state);
            let stop = Arc::clone(&stop);
            std::thread::Builder::new()
                .name("lulz-probe".to_string())
                .spawn(move || {
                    while !stop.load(Ordering::Relaxed) {
                        let next = probe_once();
                        if let Ok(mut guard) = state.lock() {
                            *guard = next;
                        }
                        repaint();
                        let mut waited = Duration::ZERO;
                        while waited < interval {
                            if stop.load(Ordering::Relaxed) {
                                return;
                            }
                            std::thread::sleep(Duration::from_millis(100));
                            waited += Duration::from_millis(100);
                        }
                    }
                })
                .ok()
        };
        Self {
            state,
            stop,
            thread,
        }
    }

    pub fn snapshot(&self) -> ProbeState {
        self.state
            .lock()
            .map(|guard| guard.clone())
            .unwrap_or_default()
    }
}

impl Drop for NetProbe {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(handle) = self.thread.take() {
            let _ = handle.join();
        }
    }
}

fn probe_once() -> ProbeState {
    let mut state = ProbeState {
        checked: Some(SystemTime::now()),
        ..ProbeState::default()
    };

    let dns_start = Instant::now();
    match ("one.one.one.one", 443u16)
        .to_socket_addrs()
        .map(|mut it| it.next())
    {
        Ok(Some(addr)) => {
            state.dns_ms = Some(dns_start.elapsed().as_secs_f32() * 1000.0);
            let start = Instant::now();
            match TcpStream::connect_timeout(&addr, Duration::from_millis(2000)) {
                Ok(_) => {
                    state.up = Some(true);
                    state.rtt_ms = Some(start.elapsed().as_secs_f32() * 1000.0);
                }
                Err(err) => {
                    state.up = Some(false);
                    state.error = Some(format!("tcp connect failed: {err}"));
                }
            }
        }
        Ok(None) => {
            state.up = Some(false);
            state.error = Some("dns returned no addresses".to_string());
        }
        Err(err) => {
            state.up = Some(false);
            state.error = Some(format!("dns resolution failed: {err}"));
        }
    }
    state
}
