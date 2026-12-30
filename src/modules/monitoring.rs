//! Monitoring module: timed sampling of CPU, memory, disk and network counters.

use std::time::Duration;

use async_trait::async_trait;
use serde_json::json;
use sysinfo::{Networks, System};

use crate::core::{Params, Result};
use crate::engine::ModuleContext;
use crate::modules::{Category, Finding, Module, ModuleMeta, ModuleOutput, ParamKind, ParamSpec};
use crate::utils::fmt_bytes;

static SAMPLE_PARAMS: [ParamSpec; 2] = [
    ParamSpec {
        key: "seconds",
        label: "Duration (s)",
        kind: ParamKind::Number,
        default: "10",
        help: "Total sampling window, 1-300 seconds.",
    },
    ParamSpec {
        key: "interval_ms",
        label: "Interval (ms)",
        kind: ParamKind::Number,
        default: "500",
        help: "Delay between samples, 100-5000 ms.",
    },
];

static SAMPLE_META: ModuleMeta = ModuleMeta {
    id: "monitoring.sample",
    name: "Resource sampling",
    category: Category::Monitoring,
    summary: "Samples CPU, memory and interface throughput over a window and reports min/avg/max.",
    params: &SAMPLE_PARAMS,
};

#[derive(Clone, Debug)]
struct Sample {
    elapsed_ms: u64,
    cpu: f32,
    memory: u64,
    rx: u64,
    tx: u64,
}

pub struct MonitorSample;

#[async_trait]
impl Module for MonitorSample {
    fn meta(&self) -> &'static ModuleMeta {
        &SAMPLE_META
    }

    async fn run(&self, ctx: &ModuleContext, params: &Params) -> Result<ModuleOutput> {
        ctx.check()?;
        let seconds = params.u64_or("seconds", 10).clamp(1, 300);
        let interval_ms = params.u64_or("interval_ms", 500).clamp(100, 5000);
        let total = ((seconds * 1000) / interval_ms).clamp(1, 3000) as u32;

        let mut system = System::new();
        system.refresh_cpu_usage();
        system.refresh_memory();
        let mut networks = Networks::new_with_refreshed_list();
        networks.refresh(true);

        ctx.info(format!("sampling {total} times every {interval_ms} ms"));

        let mut samples: Vec<Sample> = Vec::with_capacity(total as usize);
        for step in 0..total {
            ctx.check()?;
            tokio::time::sleep(Duration::from_millis(interval_ms)).await;
            ctx.check()?;

            system.refresh_cpu_usage();
            system.refresh_memory();

            // Deltas are read before refreshing, so they cover the last interval.
            let mut rx = 0u64;
            let mut tx = 0u64;
            for (_, data) in networks.iter() {
                rx = rx.saturating_add(data.received());
                tx = tx.saturating_add(data.transmitted());
            }
            networks.refresh(true);

            samples.push(Sample {
                elapsed_ms: (step as u64 + 1) * interval_ms,
                cpu: system.global_cpu_usage(),
                memory: system.used_memory(),
                rx,
                tx,
            });
            ctx.progress(step + 1, total);
        }

        let mut out = ModuleOutput::new();
        if samples.is_empty() {
            return Ok(out.with_data(json!({"samples": []})));
        }

        let cpu_min = samples.iter().map(|s| s.cpu).fold(f32::INFINITY, f32::min);
        let cpu_max = samples
            .iter()
            .map(|s| s.cpu)
            .fold(f32::NEG_INFINITY, f32::max);
        let cpu_avg = samples.iter().map(|s| s.cpu).sum::<f32>() / samples.len() as f32;
        let memory_max = samples.iter().map(|s| s.memory).max().unwrap_or(0);
        let memory_min = samples.iter().map(|s| s.memory).min().unwrap_or(0);
        let rx_total: u64 = samples.iter().map(|s| s.rx).sum();
        let tx_total: u64 = samples.iter().map(|s| s.tx).sum();

        out.push(Finding::info("samples", samples.len().to_string()));
        out.push(Finding::info(
            "cpu",
            format!("min {cpu_min:.1}% / avg {cpu_avg:.1}% / max {cpu_max:.1}%"),
        ));
        out.push(Finding::info(
            "memory",
            format!(
                "min {} / max {} of {}",
                fmt_bytes(memory_min),
                fmt_bytes(memory_max),
                fmt_bytes(system.total_memory())
            ),
        ));
        out.push(Finding::info(
            "traffic",
            format!(
                "rx {} / tx {} across all interfaces",
                fmt_bytes(rx_total),
                fmt_bytes(tx_total)
            ),
        ));
        if cpu_avg > 85.0 {
            out.push(Finding::warn(
                "cpu",
                format!("average utilisation is {cpu_avg:.1}%"),
            ));
        } else {
            out.push(Finding::ok(
                "cpu",
                format!("average utilisation is {cpu_avg:.1}%"),
            ));
        }

        let series: Vec<serde_json::Value> = samples
            .iter()
            .map(|sample| {
                json!({
                    "t_ms": sample.elapsed_ms,
                    "cpu_percent": sample.cpu,
                    "memory_bytes": sample.memory,
                    "rx_bytes": sample.rx,
                    "tx_bytes": sample.tx,
                })
            })
            .collect();

        Ok(out.with_data(json!({
            "interval_ms": interval_ms,
            "duration_s": seconds,
            "cpu": {"min": cpu_min, "avg": cpu_avg, "max": cpu_max},
            "memory": {"min": memory_min, "max": memory_max},
            "traffic": {"rx": rx_total, "tx": tx_total},
            "samples": series,
        })))
    }
}
