use crate::{
    error::{ProtoError, ProtoResult},
    types::{MessageId, Timestamp},
};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

/// XIP invocation type — embedded in `XipEnvelope`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", content = "cap")]
pub enum InvocationType {
    Invoke(String),
    Stream(String),
    Subscribe(String),
    Signal(String),
}

/// Response to an XIP invocation.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct XipResponse {
    pub id: MessageId,
    pub result: Option<serde_json::Value>,
    pub error: Option<XipErrorResponse>,
    #[serde(rename = "type")]
    pub response_type: ResponseType,
    pub seq: Option<u64>,
    #[serde(default)]
    pub metadata: HashMap<String, String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct XipErrorResponse {
    pub code: i32,
    pub message: String,
    pub details: Option<serde_json::Value>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq)]
pub enum ResponseType {
    Success,
    Error,
    Chunk,
    End,
    Event,
    Ack,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StreamChunk {
    pub stream_id: MessageId,
    pub seq: u64,
    pub data: serde_json::Value,
    pub is_last: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SubscriptionEvent {
    pub subscription_id: MessageId,
    pub event_type: String,
    pub data: serde_json::Value,
    pub timestamp: Timestamp,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignalMessage {
    pub signal_id: MessageId,
    pub signal_type: String,
    pub data: serde_json::Value,
    pub timestamp: Timestamp,
}

impl XipResponse {
    pub fn success(id: MessageId, result: serde_json::Value) -> Self {
        Self {
            id,
            result: Some(result),
            error: None,
            response_type: ResponseType::Success,
            seq: None,
            metadata: HashMap::new(),
        }
    }

    pub fn error(id: MessageId, code: i32, message: impl Into<String>) -> Self {
        Self {
            id,
            result: None,
            error: Some(XipErrorResponse {
                code,
                message: message.into(),
                details: None,
            }),
            response_type: ResponseType::Error,
            seq: None,
            metadata: HashMap::new(),
        }
    }

    pub fn chunk(id: MessageId, seq: u64, data: serde_json::Value, is_last: bool) -> Self {
        Self {
            id,
            result: Some(data),
            error: None,
            response_type: if is_last {
                ResponseType::End
            } else {
                ResponseType::Chunk
            },
            seq: Some(seq),
            metadata: HashMap::new(),
        }
    }

    pub fn end(id: MessageId) -> Self {
        Self {
            id,
            result: None,
            error: None,
            response_type: ResponseType::End,
            seq: None,
            metadata: HashMap::new(),
        }
    }

    pub fn event(id: MessageId, _event_type: impl Into<String>, data: serde_json::Value) -> Self {
        Self {
            id,
            result: Some(data),
            error: None,
            response_type: ResponseType::Event,
            seq: None,
            metadata: HashMap::new(),
        }
    }

    pub fn ack(id: MessageId) -> Self {
        Self {
            id,
            result: None,
            error: None,
            response_type: ResponseType::Ack,
            seq: None,
            metadata: HashMap::new(),
        }
    }

    pub fn is_success(&self) -> bool {
        self.error.is_none()
    }

    /// Extract the result value, mapping any error response to a `ProtoError`.
    pub fn into_result(self) -> ProtoResult<serde_json::Value> {
        match self.error {
            Some(error) => Err(map_error_code(error.code, error.message)),
            None => Ok(self.result.unwrap_or(serde_json::Value::Null)),
        }
    }
}

fn map_error_code(code: i32, message: String) -> ProtoError {
    match code {
        -32002 => ProtoError::InvalidSignature(message),
        -32003 => ProtoError::ExpiredToken(message),
        _ => ProtoError::InvalidCapability(message),
    }
}

impl StreamChunk {
    pub fn new(stream_id: MessageId, seq: u64, data: serde_json::Value, is_last: bool) -> Self {
        Self {
            stream_id,
            seq,
            data,
            is_last,
        }
    }

    pub fn is_last(&self) -> bool {
        self.is_last
    }
}

impl SubscriptionEvent {
    pub fn new(
        subscription_id: MessageId,
        event_type: impl Into<String>,
        data: serde_json::Value,
    ) -> Self {
        Self {
            subscription_id,
            event_type: event_type.into(),
            data,
            timestamp: current_timestamp(),
        }
    }
}

impl SignalMessage {
    pub fn new(
        signal_id: MessageId,
        signal_type: impl Into<String>,
        data: serde_json::Value,
    ) -> Self {
        Self {
            signal_id,
            signal_type: signal_type.into(),
            data,
            timestamp: current_timestamp(),
        }
    }
}

fn current_timestamp() -> Timestamp {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as Timestamp
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_response_types() {
        let success = XipResponse::success("inv_1".to_string(), serde_json::json!({"ok": true}));
        assert!(success.is_success());
        assert_eq!(success.response_type, ResponseType::Success);

        let err = XipResponse::error("inv_1".to_string(), -32001, "denied");
        assert!(!err.is_success());
        assert_eq!(err.response_type, ResponseType::Error);

        let chunk = XipResponse::chunk("s_1".to_string(), 1, serde_json::json!({}), false);
        assert_eq!(chunk.response_type, ResponseType::Chunk);

        let last = XipResponse::chunk("s_1".to_string(), 2, serde_json::json!({}), true);
        assert_eq!(last.response_type, ResponseType::End);
    }

    #[test]
    fn test_invocation_type_serde() {
        let invoke = InvocationType::Invoke("notes.read".to_string());
        let json = serde_json::to_string(&invoke).unwrap();
        assert!(json.contains(r#""type":"Invoke""#));

        let rt: InvocationType = serde_json::from_str(&json).unwrap();
        assert!(matches!(rt, InvocationType::Invoke(s) if s == "notes.read"));
    }
}
