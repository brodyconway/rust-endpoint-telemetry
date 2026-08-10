#![no_std]
#![no_main]

use aya_ebpf::{
    helpers::{
        bpf_get_current_comm, bpf_get_current_pid_tgid, bpf_get_current_uid_gid,
        bpf_ktime_get_ns, bpf_probe_read_user_buf, bpf_probe_read_user_str_bytes,
    },
    macros::{map, tracepoint},
    maps::ring_buf::RingBufEntry,
    maps::{PerCpuArray, RingBuf},
    programs::TracePointContext,
};
use endpoint_ebpf_common::{KernelEvent, KernelEventType, PATH_LEN};

#[map]
static EVENTS: RingBuf = RingBuf::with_byte_size(256 * 1024, 0);

#[map]
static DROPPED: PerCpuArray<u64> = PerCpuArray::with_max_entries(1, 0);

const OPENAT_FILENAME_OFFSET: usize = 24;
const OPENAT_FLAGS_OFFSET: usize = 32;
const CONNECT_USERVADDR_OFFSET: usize = 24;
const CONNECT_ADDRLEN_OFFSET: usize = 32;

fn record_dropped() {
    if let Some(counter) = DROPPED.get_ptr_mut(0) {
        unsafe {
            *counter += 1;
        }
    }
}

fn reserve() -> Option<RingBufEntry<KernelEvent>> {
    match EVENTS.reserve::<KernelEvent>(0) {
        Some(entry) => Some(entry),
        None => {
            record_dropped();
            None
        }
    }
}

#[inline(always)]
unsafe fn fill_base(event: *mut KernelEvent, event_type: KernelEventType) {
    core::ptr::write_bytes(event, 0, 1);
    (*event).event_type = event_type as u32;
    (*event).timestamp_ns = bpf_ktime_get_ns();
    (*event).pid = (bpf_get_current_pid_tgid() >> 32) as u32;
    (*event).uid = bpf_get_current_uid_gid() as u32;
    if let Ok(comm) = bpf_get_current_comm() {
        (*event).comm = comm;
    }
}

#[tracepoint]
pub fn sched_process_exec(_ctx: TracePointContext) -> u32 {
    if let Some(mut entry) = reserve() {
        unsafe {
            fill_base(entry.as_mut_ptr(), KernelEventType::Exec);
        }
        entry.submit(0);
    }
    0
}

#[tracepoint]
pub fn sched_process_exit(_ctx: TracePointContext) -> u32 {
    if let Some(mut entry) = reserve() {
        unsafe {
            fill_base(entry.as_mut_ptr(), KernelEventType::Exit);
        }
        entry.submit(0);
    }
    0
}

#[tracepoint]
pub fn sys_enter_openat(ctx: TracePointContext) -> u32 {
    if let Some(mut entry) = reserve() {
        unsafe {
            let event = entry.as_mut_ptr();
            fill_base(event, KernelEventType::Open);
            if let Ok(filename_ptr) = ctx.read_at::<*const u8>(OPENAT_FILENAME_OFFSET) {
                let _ = bpf_probe_read_user_str_bytes(filename_ptr, &mut (*event).path_or_address);
            }
            if let Ok(flags) = ctx.read_at::<i64>(OPENAT_FLAGS_OFFSET) {
                (*event).flags = flags as u64;
            }
        }
        entry.submit(0);
    }
    0
}

#[tracepoint]
pub fn sys_enter_connect(ctx: TracePointContext) -> u32 {
    if let Some(mut entry) = reserve() {
        unsafe {
            let event = entry.as_mut_ptr();
            fill_base(event, KernelEventType::Connect);
            if let Ok(addr_ptr) = ctx.read_at::<*const u8>(CONNECT_USERVADDR_OFFSET) {
                let len = ctx
                    .read_at::<u64>(CONNECT_ADDRLEN_OFFSET)
                    .unwrap_or(0)
                    .min(PATH_LEN as u64) as usize;
                if let Some(dst) = (*event).path_or_address.get_mut(..len) {
                    let _ = bpf_probe_read_user_buf(addr_ptr, dst);
                }
            }
        }
        entry.submit(0);
    }
    0
}

#[cfg(not(test))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}
