//! MQTT for Sensor Networks (MQTT-SN) (`mqttsn`) Layer 7 wire payload builder.
//!
//! Standard: OASIS / IBM MQTT-SN Protocol Specification v1.2.

use alloc::vec::Vec;

use crate::ast::MqttsnSpec;
use crate::builders::WireContext;

/// Appends the MQTT-SN 1-byte or 3-byte extended length prefix plus `rest`.
fn wrap_len(msg: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(msg.len() + 3);
    if msg.len() + 1 < 256 {
        out.push((msg.len() + 1) as u8);
    } else {
        let total = (msg.len() + 3).min(u16::MAX as usize) as u16;
        out.push(0x01);
        out.extend_from_slice(&total.to_be_bytes());
    }
    out.extend_from_slice(msg);
    out
}

/// Builds a `mqttsn` wire payload from `spec` and `payload_bytes`.
pub fn build_mqttsn_payload(
    _ctx: &WireContext<'_>,
    spec: &MqttsnSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let msgtype = spec.msgtype.unwrap_or(0x00);
    let mut inner = Vec::with_capacity(32);
    inner.push(msgtype);
    match msgtype {
        0x00 => {
            inner.push(spec.gwid.unwrap_or(1));
            inner.extend_from_slice(&spec.duration.unwrap_or(60).to_be_bytes());
        }
        0x01 => {
            inner.push(spec.gwid.unwrap_or(1));
        }
        0x04 => {
            inner.push(spec.flags.unwrap_or(0));
            inner.push(spec.protoid.unwrap_or(1));
            inner.extend_from_slice(&spec.duration.unwrap_or(60).to_be_bytes());
            inner.extend_from_slice(spec.clientid.unwrap_or("").as_bytes());
        }
        0x05 => {
            inner.push(spec.returncode.unwrap_or(0));
        }
        0x0A => {
            inner.extend_from_slice(&spec.topicid.unwrap_or(0).to_be_bytes());
            inner.extend_from_slice(&spec.msgid.unwrap_or(0).to_be_bytes());
            inner.extend_from_slice(spec.topic.unwrap_or("").as_bytes());
        }
        0x0C => {
            inner.push(spec.flags.unwrap_or(0));
            inner.extend_from_slice(&spec.topicid.unwrap_or(0).to_be_bytes());
            inner.extend_from_slice(&spec.msgid.unwrap_or(0).to_be_bytes());
        }
        0x0D => {
            inner.extend_from_slice(&spec.topicid.unwrap_or(0).to_be_bytes());
            inner.extend_from_slice(&spec.msgid.unwrap_or(0).to_be_bytes());
            inner.push(spec.returncode.unwrap_or(0));
        }
        0x12 => {
            inner.push(spec.flags.unwrap_or(0));
            inner.extend_from_slice(&spec.msgid.unwrap_or(0).to_be_bytes());
            inner.extend_from_slice(spec.topic.unwrap_or("").as_bytes());
        }
        0x16 => {
            inner.extend_from_slice(spec.clientid.unwrap_or("").as_bytes());
        }
        _ => {}
    }
    let mut body = wrap_len(&inner);
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    body
}
