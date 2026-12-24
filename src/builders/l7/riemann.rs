//! Riemann Event Stream Protocol (`riemann`) Layer 7 wire payload builder.
//!
//! Standard: Riemann Protobuf Wire Protocol (riemann.io, TCP 5555).

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::RiemannSpec;
use crate::builders::WireContext;

/// Default zero-modifier `riemann` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[0x00, 0x00, 0x00, 0x02, 0x10, 0x01];

/// Appends an unsigned protobuf base-128 varint to `out`.
fn push_varint(out: &mut Vec<u8>, mut val: usize) {
    loop {
        let byte = (val & 0x7F) as u8;
        val >>= 7;
        if val == 0 {
            out.push(byte);
            break;
        }
        out.push(byte | 0x80);
    }
}

/// Appends a protobuf length-delimited UTF-8 string field to `out`.
fn push_pb_str(out: &mut Vec<u8>, tag: u8, raw: &str) {
    let text = crate::parser::unescape_string(raw).unwrap_or_else(|_| String::from(raw));
    out.push(tag);
    push_varint(out, text.len());
    out.extend_from_slice(text.as_bytes());
}

/// Builds a `riemann` wire payload from `spec` and `payload_bytes`.
pub fn build_riemann_payload(
    _ctx: &WireContext<'_>,
    spec: &RiemannSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    if *spec == RiemannSpec::default() {
        let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
        body.extend_from_slice(DEFAULT_BODY);
        body.extend_from_slice(payload_bytes);
        return body;
    }

    let has_semantic = spec.ok.is_some()
        || spec.error.is_some()
        || spec.evhost.is_some()
        || spec.service.is_some()
        || spec.state.is_some()
        || spec.metric.is_some()
        || spec.evttl.is_some();

    let msg = if let Some(raw_data) = &spec.data
        && !has_semantic
    {
        raw_data.clone()
    } else {
        let mut m = Vec::with_capacity(64);
        m.push(0x10);
        m.push(u8::from(spec.ok.unwrap_or(true)));
        if let Some(err) = spec.error
            && !err.is_empty()
        {
            push_pb_str(&mut m, 0x1A, err);
        }
        let has_event = spec.state.is_some()
            || spec.service.is_some()
            || spec.evhost.is_some()
            || spec.metric.is_some()
            || spec.evttl.is_some();
        if has_event {
            let mut ev = Vec::with_capacity(48);
            if let Some(state) = spec.state
                && !state.is_empty()
            {
                push_pb_str(&mut ev, 0x12, state);
            }
            if let Some(service) = spec.service
                && !service.is_empty()
            {
                push_pb_str(&mut ev, 0x1A, service);
            }
            if let Some(host) = spec.evhost
                && !host.is_empty()
            {
                push_pb_str(&mut ev, 0x22, host);
            }
            if let Some(ttl_bits) = spec.evttl {
                ev.push(0x45);
                ev.extend_from_slice(&f32::from_bits(ttl_bits).to_le_bytes());
            }
            if let Some(metric_bits) = spec.metric {
                ev.push(0x7D);
                ev.extend_from_slice(&f32::from_bits(metric_bits).to_le_bytes());
            }
            m.push(0x32);
            push_varint(&mut m, ev.len());
            m.extend_from_slice(&ev);
        }
        m
    };

    let length = spec
        .length
        .unwrap_or_else(|| u32::try_from(msg.len()).unwrap_or(u32::MAX));
    let mut out = Vec::with_capacity(4 + msg.len() + payload_bytes.len());
    out.extend_from_slice(&length.to_be_bytes());
    out.extend_from_slice(&msg);
    out.extend_from_slice(payload_bytes);
    out
}
