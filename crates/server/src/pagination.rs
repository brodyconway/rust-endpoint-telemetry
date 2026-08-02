use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;

use crate::error::AppError;

pub fn encode_cursor(id: i64) -> String {
    URL_SAFE_NO_PAD.encode(id.to_string())
}

pub fn decode_cursor(cursor: &str) -> Result<i64, AppError> {
    let bytes = URL_SAFE_NO_PAD
        .decode(cursor)
        .map_err(|_| AppError::BadRequest("invalid cursor".to_string()))?;
    let text =
        String::from_utf8(bytes).map_err(|_| AppError::BadRequest("invalid cursor".to_string()))?;
    text.parse::<i64>()
        .map_err(|_| AppError::BadRequest("invalid cursor".to_string()))
}
