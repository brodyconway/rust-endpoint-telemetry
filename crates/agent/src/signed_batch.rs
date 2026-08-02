use std::io;

use uuid::Uuid;

pub const HEADER_LEN: usize = 96;

pub struct SignedBatch {
    pub agent_id: Uuid,
    pub batch_id: Uuid,
    pub signature: [u8; 64],
    pub body: Vec<u8>,
}

impl SignedBatch {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(HEADER_LEN + self.body.len());
        out.extend_from_slice(self.agent_id.as_bytes());
        out.extend_from_slice(self.batch_id.as_bytes());
        out.extend_from_slice(&self.signature);
        out.extend_from_slice(&self.body);
        out
    }

    pub fn decode(bytes: &[u8]) -> io::Result<Self> {
        if bytes.len() < HEADER_LEN {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "batch envelope shorter than header",
            ));
        }
        let agent_id = Uuid::from_slice(&bytes[0..16])
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "bad agent id"))?;
        let batch_id = Uuid::from_slice(&bytes[16..32])
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "bad batch id"))?;
        let mut signature = [0u8; 64];
        signature.copy_from_slice(&bytes[32..96]);
        let body = bytes[96..].to_vec();
        Ok(Self {
            agent_id,
            batch_id,
            signature,
            body,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encode_decode_round_trips() {
        let batch = SignedBatch {
            agent_id: Uuid::new_v4(),
            batch_id: Uuid::new_v4(),
            signature: [7u8; 64],
            body: vec![1, 2, 3, 4, 5],
        };
        let decoded = SignedBatch::decode(&batch.encode()).unwrap();
        assert_eq!(decoded.agent_id, batch.agent_id);
        assert_eq!(decoded.batch_id, batch.batch_id);
        assert_eq!(decoded.signature, batch.signature);
        assert_eq!(decoded.body, batch.body);
    }

    #[test]
    fn decode_rejects_short_input() {
        assert!(SignedBatch::decode(&[0u8; 10]).is_err());
    }
}
