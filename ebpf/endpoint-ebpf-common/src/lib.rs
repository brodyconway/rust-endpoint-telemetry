#![cfg_attr(not(test), no_std)]

#[repr(u32)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum KernelEventType {
    Exec = 0,
    Exit = 1,
    Open = 2,
    Connect = 3,
}

pub const COMM_LEN: usize = 16;
pub const PATH_LEN: usize = 256;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct KernelEvent {
    pub event_type: u32,
    pub _pad: u32,
    pub timestamp_ns: u64,
    pub pid: u32,
    pub ppid: u32,
    pub uid: u32,
    pub exit_code: i32,
    pub comm: [u8; COMM_LEN],
    pub path_or_address: [u8; PATH_LEN],
    pub flags: u64,
}

impl KernelEvent {
    pub const fn zeroed() -> Self {
        Self {
            event_type: 0,
            _pad: 0,
            timestamp_ns: 0,
            pid: 0,
            ppid: 0,
            uid: 0,
            exit_code: 0,
            comm: [0; COMM_LEN],
            path_or_address: [0; PATH_LEN],
            flags: 0,
        }
    }

    pub fn event_type(&self) -> Option<KernelEventType> {
        match self.event_type {
            0 => Some(KernelEventType::Exec),
            1 => Some(KernelEventType::Exit),
            2 => Some(KernelEventType::Open),
            3 => Some(KernelEventType::Connect),
            _ => None,
        }
    }

    pub fn as_bytes(&self) -> &[u8] {
        unsafe {
            core::slice::from_raw_parts(
                (self as *const Self) as *const u8,
                core::mem::size_of::<Self>(),
            )
        }
    }

    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < core::mem::size_of::<Self>() {
            return None;
        }
        let ptr = bytes.as_ptr() as *const Self;
        Some(unsafe { core::ptr::read_unaligned(ptr) })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_through_bytes() {
        let mut event = KernelEvent::zeroed();
        event.event_type = KernelEventType::Open as u32;
        event.pid = 4321;
        event.flags = 0o644;
        event.comm[..4].copy_from_slice(b"bash");

        let decoded = KernelEvent::from_bytes(event.as_bytes()).expect("decode");

        assert_eq!(decoded.event_type(), Some(KernelEventType::Open));
        assert_eq!(decoded.pid, 4321);
        assert_eq!(decoded.flags, 0o644);
        assert_eq!(&decoded.comm[..4], b"bash");
    }

    #[test]
    fn rejects_short_slices() {
        assert!(KernelEvent::from_bytes(&[0u8; 4]).is_none());
    }
}
