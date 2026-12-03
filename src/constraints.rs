//! Mycelium capability constraints — the wire shape.
//!
//! These are the lean, serde-only mirror of the richer enforcement structs in
//! `mycelium::capabilities` (`ResourceLimits`, `InferenceConstraints`,
//! `StorageConstraints`). The wire type lives here in `mesh-proto` — the lean
//! wire home that `xip` and `mycelium` both depend on — because the constraint
//! claim travels *inside* [`crate::XipEnvelope`], and a wire type must not live
//! in `mycelium` (which depends on `xip` → `mesh-proto`, the wrong direction).
//!
//! The serving node validates this claim against its `ResourcePool` and
//! allocates / releases around dispatch (an allocation step around dispatch), and derives its effective
//! per-call enforcement caps (max_tokens / execution timeout / max_size) from it
//! — tightening, never raising, the node defaults.
//!
//! WIRE-FORMAT NOTE (a past wire-format bug — do NOT repeat): the mesh CBOR codec
//! (cbor4ii) re-encodes a serialized `null` as an empty array, so a field that
//! serializes to `null` breaks the typed round-trip and the envelope is dropped
//! *before* the gate. Every field here is `Option` with
//! `skip_serializing_if = "Option::is_none"` so an absent constraint is OMITTED
//! from the wire, never emitted as `null`. The `#[serde(default)]` on each field
//! lets an envelope that predates a field deserialize cleanly (the constraint is
//! the whole reason the round-trip test in `mesh_wire_roundtrip.rs` exists).

use serde::{Deserialize, Serialize};

/// Mycelium capability constraints carried on the XIP wire envelope.
///
/// The caller's declared resource ceiling (`resource`) plus per-capability
/// limits (`inference`, `storage`). Absent sub-claims are omitted from the wire.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct MyceliumCapabilityConstraints {
    /// Resource-pool claim — the ceiling the caller asks the node to reserve.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource: Option<ResourceConstraints>,
    /// Inference enforcement caps (max_tokens / execution timeout / context).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inference: Option<InferenceConstraints>,
    /// Storage enforcement caps (max object size).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub storage: Option<StorageConstraints>,
}

impl MyceliumCapabilityConstraints {
    /// True when no sub-claim is present — the wire equivalent of "no constraint".
    pub fn is_empty(&self) -> bool {
        self.resource.is_none() && self.inference.is_none() && self.storage.is_none()
    }
}

/// Resource-pool claim mirroring `mycelium::capabilities::ResourceLimits`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ResourceConstraints {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpu_cores: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory_mb: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gpu_memory_mb: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub execution_time_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub storage_gb: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network_bandwidth_mbps: Option<u32>,
}

/// Inference enforcement caps.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct InferenceConstraints {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_tokens: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub execution_time_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_context: Option<u32>,
}

/// Storage enforcement caps.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct StorageConstraints {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_size_gb: Option<u32>,
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An all-absent constraint serializes to `{}` (no `null`s) — the property
    /// the CBOR wire codec needs (a past wire-format bug).
    #[test]
    fn empty_constraints_serialize_without_nulls() {
        let c = MyceliumCapabilityConstraints::default();
        assert!(c.is_empty());
        let json = serde_json::to_string(&c).unwrap();
        assert_eq!(
            json, "{}",
            "absent sub-claims must be omitted, never `null`"
        );
    }

    /// A populated inference constraint omits its absent siblings.
    #[test]
    fn populated_inference_omits_absent_fields() {
        let c = MyceliumCapabilityConstraints {
            inference: Some(InferenceConstraints {
                max_tokens: Some(100),
                ..Default::default()
            }),
            ..Default::default()
        };
        let json = serde_json::to_string(&c).unwrap();
        assert_eq!(json, r#"{"inference":{"max_tokens":100}}"#);
        let back: MyceliumCapabilityConstraints = serde_json::from_str(&json).unwrap();
        assert_eq!(back, c);
    }
}
