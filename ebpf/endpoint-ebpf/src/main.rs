//! Kernel-side eBPF programs (no_std) that hook syscalls and emit telemetry events.
#![no_std]
#![no_main]

#[cfg(not(test))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}
