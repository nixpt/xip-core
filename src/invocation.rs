use crate::{
    error::{ProtoError, ProtoResult},
    types::{MessageId, Timestamp},
};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

/// XIP invocation type — embedded in `XipEnvelope`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", content = "cap")]
#[non_exhaustive]
pub enum InvocationType {
    /// Invoke the named capability.
    Invoke(String),
    /// Stream from the named capability.
    Stream(String),
    /// Subscribe to the named capability.
    Subscribe(String),
    /// Signal the named capability.
    Signal(String),
}

/// Response to an XIP invocation.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[non_exhaustive]
pub struct XipResponse {
    /// Id of the message this response belongs to.
    pub id: MessageId,
    /// Result payload (also the data of a chunk or event); `None` for errors, `End` and `Ack` built without data.
    pub result: Option<serde_json::Value>,
    /// The error, if any. [`Self::is_success`] is true exactly when this is `None`.
    pub error: Option<XipErrorResponse>,
    /// The kind of response; serialized as `type`.
    #[serde(rename = "type")]
    pub response_type: ResponseType,
    /// Sequence number; set by [`Self::chunk`] and `None` otherwise.
    pub seq: Option<u64>,
    /// String metadata; [`Self::event`] stores `event_type` here.
    #[serde(default)]
    pub metadata: HashMap<String, String>,
}

/// The error part of a failed [`XipResponse`].
#[derive(Debug, Clone, Serialize, Deserialize)]
#[non_exhaustive]
pub struct XipErrorResponse {
    /// Numeric code. `-32001`, `-32002` and `-32003` map to `InvalidCapability`, `InvalidSignature` and `ExpiredToken` in [`XipResponse::into_result`].
    pub code: i32,
    /// Human-readable message.
    pub message: String,
    /// Optional structured detail.
    pub details: Option<serde_json::Value>,
}

/// The kind of an [`XipResponse`].
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq)]
#[non_exhaustive]
pub enum ResponseType {
    /// A successful result.
    Success,
    /// A failure; see [`XipResponse::error`].
    Error,
    /// One non-final chunk of a stream.
    Chunk,
    /// The end of a stream: a final chunk, or an empty end marker.
    End,
    /// A subscription event.
    Event,
    /// An acknowledgement carrying no result.
    Ack,
}

/// One chunk of a stream.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[non_exhaustive]
pub struct StreamChunk {
    /// Id of the stream.
    pub stream_id: MessageId,
    /// Position of this chunk.
    pub seq: u64,
    /// The chunk's payload.
    pub data: serde_json::Value,
    /// True on the final chunk.
    pub is_last: bool,
}

/// An event delivered on a subscription.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[non_exhaustive]
pub struct SubscriptionEvent {
    /// Id of the subscription.
    pub subscription_id: MessageId,
    /// Application-defined event type.
    pub event_type: String,
    /// The event's payload.
    pub data: serde_json::Value,
    /// Creation time, unix seconds.
    pub timestamp: Timestamp,
}

/// A one-way signal message.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[non_exhaustive]
pub struct SignalMessage {
    /// Id of the signal.
    pub signal_id: MessageId,
    /// Application-defined signal type.
    pub signal_type: String,
    /// The signal's payload.
    pub data: serde_json::Value,
    /// Creation time, unix seconds.
    pub timestamp: Timestamp,
}

impl XipResponse {
    /// A success response carrying `result`.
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

    /// An error response with `code` and `message` and no details.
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

    /// A stream chunk response numbered `seq`; its type is `End` when `is_last` and `Chunk` otherwise.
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

    /// An end-of-stream response with no data.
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

    /// An event response carrying `data`, with `event_type` in its metadata.
    pub fn event(id: MessageId, event_type: impl Into<String>, data: serde_json::Value) -> Self {
        let mut metadata = HashMap::new();
        metadata.insert("event_type".to_string(), event_type.into());
        Self {
            id,
            result: Some(data),
            error: None,
            response_type: ResponseType::Event,
            seq: None,
            metadata,
        }
    }

    /// An acknowledgement response with no result.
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

    /// True if there is no error.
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
        -32001 => ProtoError::InvalidCapability(message),
        code => ProtoError::UnknownErrorCode { code, message },
    }
}

impl StreamChunk {
    /// A chunk of stream `stream_id` at position `seq`.
    pub fn new(stream_id: MessageId, seq: u64, data: serde_json::Value, is_last: bool) -> Self {
        Self {
            stream_id,
            seq,
            data,
            is_last,
        }
    }

    /// True on the final chunk.
    pub fn is_last(&self) -> bool {
        self.is_last
    }
}

impl SubscriptionEvent {
    /// An event stamped with the current time.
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
    /// A signal stamped with the current time.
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
