//! Fluentd Forward Protocol v1 (`fluentd`) Layer 7 wire payload builder.
//!
//! Standard: Fluentd Forward Protocol v1 Spec (<https://github.com/fluent/fluentd/wiki/Forward-Protocol-Specification-v1>).

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::FluentdSpec;
use crate::builders::WireContext;

/// Appends a MessagePack string (`fixstr`/`str8`/`str16`/`str32`).
fn push_mp_str(out: &mut Vec<u8>, text: &str) {
    let bytes = text.as_bytes();
    let len = bytes.len();
    if len <= 31 {
        out.push(0xA0 | (u8::try_from(len).unwrap_or(0)));
    } else if len <= 255 {
        out.push(0xD9);
        out.push(u8::try_from(len).unwrap_or(0));
    } else if len <= 65_535 {
        out.push(0xDA);
        out.extend_from_slice(&u16::try_from(len).unwrap_or(u16::MAX).to_be_bytes());
    } else {
        out.push(0xDB);
        out.extend_from_slice(&u32::try_from(len).unwrap_or(u32::MAX).to_be_bytes());
    }
    out.extend_from_slice(bytes);
}

/// Appends a MessagePack binary buffer (`bin8`/`bin16`/`bin32`).
fn push_mp_bin(out: &mut Vec<u8>, bytes: &[u8]) {
    let len = bytes.len();
    if len <= 255 {
        out.push(0xC4);
        out.push(u8::try_from(len).unwrap_or(0));
    } else if len <= 65_535 {
        out.push(0xC5);
        out.extend_from_slice(&u16::try_from(len).unwrap_or(u16::MAX).to_be_bytes());
    } else {
        out.push(0xC6);
        out.extend_from_slice(&u32::try_from(len).unwrap_or(u32::MAX).to_be_bytes());
    }
    out.extend_from_slice(bytes);
}

/// Appends a MessagePack unsigned 32-bit integer in canonical minimal encoding.
fn push_mp_u32(out: &mut Vec<u8>, val: u32) {
    if val <= 0x7F {
        out.push(u8::try_from(val).unwrap_or(0));
    } else if val <= 0xFF {
        out.push(0xCC);
        out.push(u8::try_from(val).unwrap_or(0));
    } else if val <= 0xFFFF {
        out.push(0xCD);
        out.extend_from_slice(&u16::try_from(val).unwrap_or(0).to_be_bytes());
    } else {
        out.push(0xCE);
        out.extend_from_slice(&val.to_be_bytes());
    }
}

/// Appends a single MessagePack record map `{"msg": record}`.
fn push_mp_record(out: &mut Vec<u8>, record: &str) {
    out.push(0x81);
    push_mp_str(out, "msg");
    push_mp_str(out, record);
}

/// Appends an optional MessagePack ACK option map `{"chunk": chunk}`.
fn push_mp_chunk_opt(out: &mut Vec<u8>, chunk: &str) {
    out.push(0x81);
    push_mp_str(out, "chunk");
    push_mp_str(out, chunk);
}

/// Builds a `fluentd` wire payload from `spec` and `payload_bytes`.
pub fn build_fluentd_payload(
    _ctx: &WireContext<'_>,
    spec: &FluentdSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    if let Some(raw) = spec.rawmp.as_deref() {
        let mut out = Vec::with_capacity(raw.len() + payload_bytes.len());
        out.extend_from_slice(raw);
        if !payload_bytes.is_empty() {
            out.extend_from_slice(payload_bytes);
        }
        return out;
    }

    let mode = spec.mode.unwrap_or("message");
    let tag = match spec.tag {
        Some(raw) => crate::parser::unescape_string(raw).unwrap_or_else(|_| String::from(raw)),
        None => String::from("app.test"),
    };
    let evtime = spec.evtime.unwrap_or(1_700_000_000);
    let record = match spec.record {
        Some(raw) => crate::parser::unescape_string(raw).unwrap_or_else(|_| String::from(raw)),
        None => String::from("hi"),
    };
    let chunk = spec
        .chunk
        .map(|raw| crate::parser::unescape_string(raw).unwrap_or_else(|_| String::from(raw)));

    let mut out = Vec::with_capacity(64 + tag.len() + record.len() + payload_bytes.len());
    match mode {
        "forward" => {
            out.push(if chunk.is_some() { 0x93 } else { 0x92 });
            push_mp_str(&mut out, &tag);
            out.push(0x91);
            out.push(0x92);
            push_mp_u32(&mut out, evtime);
            push_mp_record(&mut out, &record);
            if let Some(ref c) = chunk {
                push_mp_chunk_opt(&mut out, c);
            }
        }
        "packed" => {
            out.push(if chunk.is_some() { 0x93 } else { 0x92 });
            push_mp_str(&mut out, &tag);
            let mut entry = Vec::with_capacity(16 + record.len());
            entry.push(0x92);
            push_mp_u32(&mut entry, evtime);
            push_mp_record(&mut entry, &record);
            push_mp_bin(&mut out, &entry);
            if let Some(ref c) = chunk {
                push_mp_chunk_opt(&mut out, c);
            }
        }
        _ => {
            out.push(if chunk.is_some() { 0x94 } else { 0x93 });
            push_mp_str(&mut out, &tag);
            push_mp_u32(&mut out, evtime);
            push_mp_record(&mut out, &record);
            if let Some(ref c) = chunk {
                push_mp_chunk_opt(&mut out, c);
            }
        }
    }
    if !payload_bytes.is_empty() {
        out.extend_from_slice(payload_bytes);
    }
    out
}
