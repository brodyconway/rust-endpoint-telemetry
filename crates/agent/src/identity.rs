use std::fs;
use std::io;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::Command;

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use ed25519_dalek::{Signature, Signer, SigningKey};
use protocol::enrollment::{EnrollRequest, EnrollResponse};
use rand::rngs::OsRng;
use reqwest::Client;
use uuid::Uuid;

const KEY_FILE: &str = "agent.key";
const ID_FILE: &str = "agent.id";

pub struct Identity {
    pub agent_id: Uuid,
    signing_key: SigningKey,
}

impl Identity {
    pub fn generate(agent_id: Uuid) -> Self {
        Self {
            agent_id,
            signing_key: SigningKey::generate(&mut OsRng),
        }
    }

    pub fn sign(&self, message: &[u8]) -> [u8; 64] {
        let signature: Signature = self.signing_key.sign(message);
        signature.to_bytes()
    }

    pub fn verifying_key_b64(&self) -> String {
        STANDARD.encode(self.signing_key.verifying_key().to_bytes())
    }

    pub async fn load_or_enroll(
        dir: &Path,
        base_url: &str,
        token: Option<&str>,
        client: &Client,
    ) -> io::Result<Self> {
        let key_path = dir.join(KEY_FILE);
        let id_path = dir.join(ID_FILE);

        if key_path.exists() && id_path.exists() {
            let key_bytes = fs::read(&key_path)?;
            let array: [u8; 32] = key_bytes
                .as_slice()
                .try_into()
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "bad key length"))?;
            let signing_key = SigningKey::from_bytes(&array);
            let id_text = fs::read_to_string(&id_path)?;
            let agent_id = Uuid::parse_str(id_text.trim())
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "bad agent id"))?;
            return Ok(Self { agent_id, signing_key });
        }

        fs::create_dir_all(dir)?;
        let signing_key = SigningKey::generate(&mut OsRng);
        write_private_key(&key_path, &signing_key)?;

        let token = token.ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "enrollment token required")
        })?;
        let request = EnrollRequest {
            enrollment_token: token.to_string(),
            public_key: STANDARD.encode(signing_key.verifying_key().to_bytes()),
            hostname: hostname(),
            os: std::env::consts::OS.to_string(),
            kernel_version: kernel_version(),
        };
        let url = format!("{}/v1/agents/enroll", base_url.trim_end_matches('/'));
        let response = client
            .post(&url)
            .json(&request)
            .send()
            .await
            .map_err(io::Error::other)?;
        if !response.status().is_success() {
            return Err(io::Error::other(format!(
                "enrollment rejected: {}",
                response.status()
            )));
        }
        let enrolled: EnrollResponse = response.json().await.map_err(io::Error::other)?;
        fs::write(&id_path, enrolled.agent_id.to_string())?;

        Ok(Self {
            agent_id: enrolled.agent_id,
            signing_key,
        })
    }
}

fn write_private_key(path: &Path, key: &SigningKey) -> io::Result<()> {
    fs::write(path, key.to_bytes())?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    Ok(())
}

fn hostname() -> String {
    std::env::var("HOSTNAME").unwrap_or_else(|_| "unknown-host".to_string())
}

fn kernel_version() -> String {
    Command::new("uname")
        .arg("-r")
        .output()
        .ok()
        .filter(|output| output.status.success())
        .and_then(|output| String::from_utf8(output.stdout).ok())
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
        .unwrap_or_else(|| "unknown".to_string())
}
