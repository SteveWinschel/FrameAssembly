//! gNMI (gRPC Network Management Interface) (`gnmi`) Layer 7 wire payload builder.
//!
//! Standard: OpenConfig gNMI Spec v0.10 (<https://github.com/openconfig/reference/blob/master/rpc/gnmi/gnmi-specification.md>).

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::GnmiSpec;
use crate::builders::WireContext;

/// HTTP/2 client connection preface followed by an empty SETTINGS frame (33 bytes).
pub(crate) const H2_PREFACE_SETTINGS: &[u8] = &[
    0x50, 0x52, 0x49, 0x20, 0x2A, 0x20, 0x48, 0x54, 0x54, 0x50, 0x2F, 0x32, 0x2E, 0x30, 0x0D, 0x0A,
    0x0D, 0x0A, 0x53, 0x4D, 0x0D, 0x0A, 0x0D, 0x0A, 0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00,
    0x00,
];

/// Appends an unsigned LEB128 varint.
fn push_varint(out: &mut Vec<u8>, mut val: u64) {
    loop {
        let mut byte = u8::try_from(val & 0x7F).unwrap_or(0);
        val >>= 7;
        if val != 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if val == 0 {
            break;
        }
    }
}

/// Appends a protobuf length-delimited field `(field_num << 3) | 2`.
fn push_pb_bytes(out: &mut Vec<u8>, field_num: u8, bytes: &[u8]) {
    out.push((field_num << 3) | 2);
    push_varint(out, u64::try_from(bytes.len()).unwrap_or(u64::MAX));
    out.extend_from_slice(bytes);
}

/// Builds a `gnmi` wire payload from `spec` and `payload_bytes`.
pub fn build_gnmi_payload(
    _ctx: &WireContext<'_>,
    spec: &GnmiSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let has_mods = spec.rpc.is_some()
        || spec.path.is_some()
        || spec.encoding.is_some()
        || spec.submode.is_some()
        || spec.interval.is_some()
        || spec.streamid.is_some()
        || spec.body.is_some();
    if !has_mods {
        let mut out = Vec::with_capacity(H2_PREFACE_SETTINGS.len() + payload_bytes.len());
        out.extend_from_slice(H2_PREFACE_SETTINGS);
        if !payload_bytes.is_empty() {
            out.extend_from_slice(payload_bytes);
        }
        return out;
    }

    let mut pb = Vec::new();
    if let Some(raw) = spec.rpc {
        let dec = crate::parser::unescape_string(raw).unwrap_or_else(|_| String::from(raw));
        push_pb_bytes(&mut pb, 1, dec.as_bytes());
    }
    if let Some(raw) = spec.path {
        let dec = crate::parser::unescape_string(raw).unwrap_or_else(|_| String::from(raw));
        push_pb_bytes(&mut pb, 2, dec.as_bytes());
    }
    if let Some(raw) = spec.encoding {
        let dec = crate::parser::unescape_string(raw).unwrap_or_else(|_| String::from(raw));
        push_pb_bytes(&mut pb, 3, dec.as_bytes());
    }
    if let Some(raw) = spec.submode {
        let dec = crate::parser::unescape_string(raw).unwrap_or_else(|_| String::from(raw));
        push_pb_bytes(&mut pb, 4, dec.as_bytes());
    }
    if let Some(interval) = spec.interval {
        pb.push(5 << 3);
        push_varint(&mut pb, interval);
    }
    if let Some(body) = spec.body.as_deref() {
        push_pb_bytes(&mut pb, 6, body);
    }

    let grpc_len = 5usize.saturating_add(pb.len());
    let stream_id = spec.streamid.unwrap_or(1) & 0x7FFF_FFFF;
    let mut out =
        Vec::with_capacity(H2_PREFACE_SETTINGS.len() + 9 + grpc_len + payload_bytes.len());
    out.extend_from_slice(H2_PREFACE_SETTINGS);
    let len_be = u32::try_from(grpc_len).unwrap_or(0x00FF_FFFF).to_be_bytes();
    out.extend_from_slice(&len_be[1..4]);
    out.push(0x00);
    out.push(0x01);
    out.extend_from_slice(&stream_id.to_be_bytes());
    out.push(0x00);
    out.extend_from_slice(&u32::try_from(pb.len()).unwrap_or(u32::MAX).to_be_bytes());
    out.extend_from_slice(&pb);
    if !payload_bytes.is_empty() {
        out.extend_from_slice(payload_bytes);
    }
    out
}
