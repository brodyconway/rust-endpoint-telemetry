use uuid::Uuid;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ProcessInstanceId(u128);

impl ProcessInstanceId {
    pub fn as_u128(self) -> u128 {
        self.0
    }

    pub fn to_hex(self) -> String {
        format!("{:032x}", self.0)
    }
}

impl std::fmt::Display for ProcessInstanceId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:032x}", self.0)
    }
}

pub fn process_instance_id(
    agent_id: Uuid,
    boot_id: Uuid,
    pid: u32,
    process_start_time: u64,
) -> ProcessInstanceId {
    let mut bytes = Vec::with_capacity(16 + 16 + 4 + 8);
    bytes.extend_from_slice(agent_id.as_bytes());
    bytes.extend_from_slice(boot_id.as_bytes());
    bytes.extend_from_slice(&pid.to_le_bytes());
    bytes.extend_from_slice(&process_start_time.to_le_bytes());

    ProcessInstanceId(fnv1a_128(&bytes))
}

fn fnv1a_128(data: &[u8]) -> u128 {
    const OFFSET_BASIS: u128 = 0x6c62_272e_07bb_0142_62b8_2175_6295_c58d;
    const PRIME: u128 = 0x0000_0000_0100_0000_0000_0000_0000_013b;

    let mut hash = OFFSET_BASIS;
    for &byte in data {
        hash ^= byte as u128;
        hash = hash.wrapping_mul(PRIME);
    }
    hash
}
