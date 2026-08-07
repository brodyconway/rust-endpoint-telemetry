use std::fs;
use std::time::{SystemTime, UNIX_EPOCH};

use aya::maps::{Array, PerCpuArray, RingBuf};
use aya::programs::TracePoint;
use aya::Ebpf;
use endpoint_ebpf_common::KernelEvent;
use protocol::TelemetryEvent;
use tokio::io::unix::AsyncFd;
use tokio::sync::mpsc::Sender;
use uuid::Uuid;

use super::kernel_event::{
    build_telemetry_event, c_string, parse_cmdline, parse_stat_ppid_starttime, Enrichment,
};

pub struct EbpfCollector {
    agent_id: Uuid,
    max_events: Option<u64>,
}

struct SystemContext {
    boot_id: Uuid,
    boot_time_secs: u64,
    clock_ticks: u64,
    hostname: String,
}

impl EbpfCollector {
    pub fn new(max_events: Option<u64>, agent_id: Uuid) -> Self {
        Self { agent_id, max_events }
    }

    pub async fn run(self, tx: Sender<TelemetryEvent>) {
        if let Err(error) = self.run_inner(tx).await {
            eprintln!("ebpf collector stopped: {error}");
        }
    }

    async fn run_inner(self, tx: Sender<TelemetryEvent>) -> anyhow::Result<()> {
        bump_memlock_rlimit();

        let mut bpf = Ebpf::load(aya::include_bytes_aligned!(concat!(
            env!("OUT_DIR"),
            "/endpoint-ebpf"
        )))?;

        attach(&mut bpf, "sched_process_exec", "sched", "sched_process_exec")?;
        attach(&mut bpf, "sched_process_exit", "sched", "sched_process_exit")?;
        attach(&mut bpf, "sys_enter_openat", "syscalls", "sys_enter_openat")?;
        attach(&mut bpf, "sys_enter_connect", "syscalls", "sys_enter_connect")?;

        let system = read_system_context();
        let mut ring = RingBuf::try_from(bpf.take_map("EVENTS").expect("EVENTS map"))?;
        let mut async_fd = AsyncFd::new(ring_fd(&ring))?;
        let mut sequence_number: u64 = 0;

        loop {
            let mut guard = async_fd.readable_mut().await?;
            while let Some(item) = ring.next() {
                let Some(event) = KernelEvent::from_bytes(&item) else {
                    continue;
                };
                let enrichment = enrich(&event, &system);
                let telemetry = build_telemetry_event(
                    &event,
                    &enrichment,
                    self.agent_id,
                    system.boot_id,
                    &system.hostname,
                    sequence_number,
                    unix_millis(),
                );
                if tx.send(telemetry).await.is_err() {
                    return Ok(());
                }
                sequence_number += 1;
                if let Some(max) = self.max_events {
                    if sequence_number >= max {
                        return Ok(());
                    }
                }
            }
            guard.clear_ready();
            log_dropped(&mut bpf);
        }
    }
}

fn attach(bpf: &mut Ebpf, program: &str, category: &str, name: &str) -> anyhow::Result<()> {
    let program: &mut TracePoint = bpf
        .program_mut(program)
        .ok_or_else(|| anyhow::anyhow!("program {program} missing"))?
        .try_into()?;
    program.load()?;
    program.attach(category, name)?;
    Ok(())
}

fn enrich(event: &KernelEvent, system: &SystemContext) -> Enrichment {
    let pid = event.pid;
    let executable = fs::read_link(format!("/proc/{pid}/exe"))
        .map(|path| path.to_string_lossy().into_owned())
        .unwrap_or_default();
    let command_line = fs::read(format!("/proc/{pid}/cmdline"))
        .map(|bytes| parse_cmdline(&bytes))
        .unwrap_or_default();
    let (ppid, process_start_time) = fs::read_to_string(format!("/proc/{pid}/stat"))
        .ok()
        .and_then(|stat| parse_stat_ppid_starttime(&stat))
        .map(|(ppid, ticks)| {
            let start_secs = system.boot_time_secs + ticks / system.clock_ticks.max(1);
            (ppid, start_secs * 1000)
        })
        .unwrap_or((0, 0));

    let command_line = if command_line.is_empty() {
        vec![c_string(&event.comm)]
    } else {
        command_line
    };

    Enrichment {
        executable,
        command_line,
        ppid,
        process_start_time,
    }
}

fn read_system_context() -> SystemContext {
    let boot_id = fs::read_to_string("/proc/sys/kernel/random/boot_id")
        .ok()
        .and_then(|raw| Uuid::parse_str(raw.trim()).ok())
        .unwrap_or_else(Uuid::new_v4);
    let boot_time_secs = fs::read_to_string("/proc/stat")
        .ok()
        .and_then(|stat| {
            stat.lines()
                .find_map(|line| line.strip_prefix("btime "))
                .and_then(|value| value.trim().parse().ok())
        })
        .unwrap_or(0);
    let clock_ticks = unsafe { libc::sysconf(libc::_SC_CLK_TCK) } as u64;
    let hostname = fs::read_to_string("/proc/sys/kernel/hostname")
        .map(|value| value.trim().to_string())
        .unwrap_or_else(|_| "ebpf-host".to_string());

    SystemContext {
        boot_id,
        boot_time_secs,
        clock_ticks: clock_ticks.max(1),
        hostname,
    }
}

fn log_dropped(bpf: &mut Ebpf) {
    let Some(map) = bpf.map("DROPPED") else {
        return;
    };
    let Ok(dropped): Result<PerCpuArray<_, u64>, _> = PerCpuArray::try_from(map) else {
        return;
    };
    if let Ok(values) = dropped.get(&0, 0) {
        let total: u64 = values.iter().copied().sum();
        if total > 0 {
            eprintln!("ebpf dropped_events: {total}");
        }
    }
}

fn ring_fd(ring: &RingBuf<aya::maps::MapData>) -> std::os::fd::RawFd {
    use std::os::fd::AsRawFd;
    ring.as_raw_fd()
}

fn bump_memlock_rlimit() {
    let limit = libc::rlimit {
        rlim_cur: libc::RLIM_INFINITY,
        rlim_max: libc::RLIM_INFINITY,
    };
    unsafe {
        libc::setrlimit(libc::RLIMIT_MEMLOCK, &limit);
    }
}

fn unix_millis() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}
