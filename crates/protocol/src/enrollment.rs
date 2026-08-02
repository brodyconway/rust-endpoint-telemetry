use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EnrollRequest {
    pub enrollment_token: String,
    pub public_key: String,
    pub hostname: String,
    pub os: String,
    pub kernel_version: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EnrollResponse {
    pub agent_id: Uuid,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enroll_request_round_trips_through_json() {
        let request = EnrollRequest {
            enrollment_token: "secret".to_string(),
            public_key: "cHVia2V5".to_string(),
            hostname: "host-1".to_string(),
            os: "linux".to_string(),
            kernel_version: "6.1.0".to_string(),
        };
        let json = serde_json::to_string(&request).unwrap();
        let back: EnrollRequest = serde_json::from_str(&json).unwrap();
        assert_eq!(back.enrollment_token, "secret");
        assert_eq!(back.public_key, "cHVia2V5");
        assert_eq!(back.os, "linux");
    }

    #[test]
    fn enroll_response_round_trips_through_json() {
        let id = Uuid::new_v4();
        let json = serde_json::to_string(&EnrollResponse { agent_id: id }).unwrap();
        let back: EnrollResponse = serde_json::from_str(&json).unwrap();
        assert_eq!(back.agent_id, id);
    }
}
