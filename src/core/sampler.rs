use std::net::UdpSocket;
use std::sync::Mutex;

use sysinfo::{Disks, Networks, ProcessesToUpdate, System};

use crate::utils::fmt_bytes;

/// Snapshot of live host statistics sampled directly from the OS.
#[derive(Clone, Debug, Default)]
pub struct LiveStats {
    pub cpu_percent: f32,
    pub mem_used: u64,
    pub mem_total: u64,
    pub net_rx: u64,
    pub net_tx: u64,
    pub process_count: usize,
    pub uptime_secs: u64,
    pub outbound_ip: Option<String>,
    pub cpu_brand: String,
    pub cores: usize,
}

impl LiveStats {
    pub fn mem_fraction(&self) -> f32 {
        if self.mem_total == 0 {
            0.0
        } else {
            self.mem_used as f32 / self.mem_total as f32
        }
    }

    pub fn mem_summary(&self) -> String {
        format!(
            "{} / {}",
            fmt_bytes(self.mem_used),
            fmt_bytes(self.mem_total)
        )
    }
}

/// Owns the `sysinfo` handles so sampling does not allocate on every frame.
pub struct Sampler {
    system: System,
    networks: Networks,
    disks: Disks,
    outbound_ip: Mutex<Option<String>>,
    cores: usize,
    cpu_brand: String,
}

impl Sampler {
    pub fn new() -> Self {
        let mut system = System::new();
        system.refresh_cpu_usage();
        system.refresh_memory();
        system.refresh_processes(ProcessesToUpdate::All, true);

        let mut networks = Networks::new_with_refreshed_list();
        networks.refresh(true);

        let disks = Disks::new_with_refreshed_list();
        let cores = system.cpus().len().max(1);
        let cpu_brand = system
            .cpus()
            .first()
            .map(|cpu| cpu.brand().trim().to_string())
            .unwrap_or_default();

        Self {
            system,
            networks,
            disks,
            outbound_ip: Mutex::new(outbound_ip()),
            cores,
            cpu_brand,
        }
    }

    /// Refreshes OS counters and returns the current snapshot.
    pub fn tick(&mut self) -> LiveStats {
        self.system.refresh_cpu_usage();
        self.system.refresh_memory();
        self.system.refresh_processes(ProcessesToUpdate::All, true);
        self.networks.refresh(true);

        let mut rx = 0u64;
        let mut tx = 0u64;
        for (_, data) in self.networks.iter() {
            rx = rx.saturating_add(data.total_received());
            tx = tx.saturating_add(data.total_transmitted());
        }

        if self
            .outbound_ip
            .lock()
            .map(|v| v.is_none())
            .unwrap_or(false)
        {
            if let Ok(mut guard) = self.outbound_ip.lock() {
                *guard = outbound_ip();
            }
        }

        LiveStats {
            cpu_percent: self.system.global_cpu_usage(),
            mem_used: self.system.used_memory(),
            mem_total: self.system.total_memory(),
            net_rx: rx,
            net_tx: tx,
            process_count: self.system.processes().len(),
            uptime_secs: System::uptime(),
            outbound_ip: self.outbound_ip.lock().ok().and_then(|guard| guard.clone()),
            cpu_brand: self.cpu_brand.clone(),
            cores: self.cores,
        }
    }

    /// Disk list as `(mount point, total, available)`.
    pub fn disks(&mut self) -> Vec<(String, u64, u64)> {
        self.disks.refresh(true);
        self.disks
            .iter()
            .map(|disk| {
                let label = disk.mount_point().display().to_string();
                (label, disk.total_space(), disk.available_space())
            })
            .collect()
    }
}

impl Default for Sampler {
    fn default() -> Self {
        Self::new()
    }
}

/// Determines the address of the interface that would carry outbound traffic
/// without sending a packet (connected UDP socket, never written to).
fn outbound_ip() -> Option<String> {
    let socket = UdpSocket::bind("0.0.0.0:0").ok()?;
    socket.connect("1.1.1.1:80").ok()?;
    socket.local_addr().ok().map(|addr| addr.ip().to_string())
}
