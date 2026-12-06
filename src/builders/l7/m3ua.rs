//! MTP3 User Adaptation Layer (M3UA, RFC 4666) Layer 7 wire payload builder.
//!
//! This module serializes [`M3uaSpec`] into an RFC 4666 SIGTRAN M3UA message over SCTP port
//! `2905` (PPID `3`). Zero-argument `m3ua` emits an 8-byte ASPSM `ASP Up` message
//! (`[1, 0, 3, 1, 0, 0, 0, 8]`) to avoid empty ISUP dissection traps, while `data` frames wrap
//! optional `Routing Context` (`0x0006`) and 4-byte-padded `Protocol Data` (`0x0210`) TLVs.

use alloc::vec::Vec;

use crate::ast::*;
use crate::builders::WireContext;

/// Appends a 4-byte-aligned RFC 4666 M3UA Variable Length Parameter TLV.
fn push_m3ua_tlv(out: &mut Vec<u8>, tag: u16, value: &[u8]) {
    let total_len = 4u16.saturating_add(value.len().min(u16::MAX as usize - 4) as u16);
    out.extend_from_slice(&tag.to_be_bytes());
    out.extend_from_slice(&total_len.to_be_bytes());
    let val_len = (total_len - 4) as usize;
    out.extend_from_slice(&value[..val_len]);
    let pad = (4 - (val_len % 4)) % 4;
    out.resize(out.len() + pad, 0);
}

/// Resolves [`M3uaSpec`] message flags and parameter presence into `(msg_class, msg_type)`.
fn resolve_m3ua_kind(spec: &M3uaSpec, payload_bytes: &[u8]) -> (u8, u8) {
    if spec.is_asp_up_ack {
        (3, 4)
    } else if spec.is_asp_active {
        (4, 1)
    } else if spec.is_asp_active_ack {
        (4, 3)
    } else if spec.is_beat {
        (3, 3)
    } else if spec.is_beat_ack {
        (3, 6)
    } else if spec.is_data
        || (!spec.is_asp_up
            && (spec.opc.is_some() || spec.dpc.is_some() || !payload_bytes.is_empty()))
    {
        (1, 1)
    } else if !spec.is_asp_up && spec.routing_ctx.is_some() {
        (4, 1)
    } else {
        (3, 1)
    }
}

/// Builds an RFC 4666 M3UA common header and parameter payload.
pub fn build_m3ua_payload(_ctx: &WireContext, spec: &M3uaSpec, payload_bytes: &[u8]) -> Vec<u8> {
    let (msg_class, msg_type) = resolve_m3ua_kind(spec, payload_bytes);
    let mut tlvs = Vec::new();

    if let Some(rctx) = spec.routing_ctx {
        push_m3ua_tlv(&mut tlvs, 0x0006, &rctx.to_be_bytes());
    }

    if msg_class == 1 && msg_type == 1 {
        let opc = spec.opc.unwrap_or(1);
        let dpc = spec.dpc.unwrap_or(2);
        let user_data = if payload_bytes.is_empty() {
            &[0x00u8, 0x00, 0x00, 0x00][..]
        } else {
            payload_bytes
        };
        let mut pdata = Vec::with_capacity(12 + user_data.len());
        pdata.extend_from_slice(&opc.to_be_bytes());
        pdata.extend_from_slice(&dpc.to_be_bytes());
        pdata.push(0x06);
        pdata.push(0x02);
        pdata.push(0x00);
        pdata.push(0x01);
        pdata.extend_from_slice(user_data);
        push_m3ua_tlv(&mut tlvs, 0x0210, &pdata);
    } else if !payload_bytes.is_empty() {
        tlvs.extend_from_slice(payload_bytes);
        let pad = (4 - (tlvs.len() % 4)) % 4;
        tlvs.resize(tlvs.len() + pad, 0);
    }

    let total_len = 8u32.saturating_add(tlvs.len() as u32);
    let mut out = Vec::with_capacity(total_len as usize);
    out.push(0x01);
    out.push(0x00);
    out.push(msg_class);
    out.push(msg_type);
    out.extend_from_slice(&total_len.to_be_bytes());
    out.extend_from_slice(&tlvs);
    out
}
