//! MTP3 User Adaptation Layer (M3UA, RFC 4666) Layer 7 reverse decompiler.
//!
//! This module implements fuzz-safe reverse dissection for `m3ua` SCTP packets on port `2905`
//! (PPID `3`). It strictly checks the 8-byte RFC 4666 common header (`version = 1`, `reserved = 0`,
//! 4-byte-aligned message length), maps ASPSM/ASPTM/Transfer classes and types back to canonical
//! `.frasm` flags (`aspupack`, `aspactive`, `aspactiveack`, `beat`, `beatack`, `data`), and extracts
//! `routingctx`, `opc`, `dpc`, and any custom `Protocol Data` user payload for lossless roundtripping.

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;

use crate::ast::{Protocol, TransportProto};
use crate::reverse::ProtocolDissection;

/// Dissects an RFC 4666 M3UA message over SCTP or universal carriers on port `2905`.
pub(crate) fn dissect_m3ua(
    transport: TransportProto,
    src_port: u16,
    dst_port: u16,
    payload: &[u8],
) -> Option<ProtocolDissection> {
    if !transport.is_universal_carrier()
        || !(src_port == 2905 || dst_port == 2905)
        || payload.len() < 8
    {
        return None;
    }

    if payload[0] != 0x01 || payload[1] != 0x00 {
        return None;
    }
    let msg_class = payload[2];
    let msg_type = payload[3];
    let msg_len = u32::from_be_bytes([payload[4], payload[5], payload[6], payload[7]]) as usize;
    if msg_len < 8 || msg_len != payload.len() || !msg_len.is_multiple_of(4) {
        return None;
    }

    let mode_flag = match (msg_class, msg_type) {
        (3, 1) => Some(""),
        (3, 4) => Some(" aspupack"),
        (4, 1) => Some(" aspactive"),
        (4, 3) => Some(" aspactiveack"),
        (3, 3) => Some(" beat"),
        (3, 6) => Some(" beatack"),
        (1, 1) => Some(" data"),
        _ => None,
    }?;

    let mut routing_ctx: Option<u32> = None;
    let mut opc: Option<u32> = None;
    let mut dpc: Option<u32> = None;
    let mut residual = Vec::new();
    let mut saw_pdata = false;

    let mut pos = 8usize;
    while pos < payload.len() {
        let hdr = payload.get(pos..pos.checked_add(4)?)?;
        let tag = u16::from_be_bytes([hdr[0], hdr[1]]);
        let tlv_len = u16::from_be_bytes([hdr[2], hdr[3]]) as usize;
        if tlv_len < 4 {
            return None;
        }
        let pad = (4 - (tlv_len % 4)) % 4;
        let padded_len = tlv_len.checked_add(pad)?;
        let tlv_end = pos.checked_add(tlv_len)?;
        let padded_end = pos.checked_add(padded_len)?;
        if padded_end > payload.len() {
            return None;
        }
        let val = payload.get(pos + 4..tlv_end)?;

        match tag {
            0x0006 if tlv_len == 8 && routing_ctx.is_none() => {
                routing_ctx = Some(u32::from_be_bytes([val[0], val[1], val[2], val[3]]));
            }
            0x0210 if msg_class == 1 && msg_type == 1 && !saw_pdata && val.len() >= 12 => {
                saw_pdata = true;
                if val[8..12] != [0x06, 0x02, 0x00, 0x01] {
                    return None;
                }
                opc = Some(u32::from_be_bytes([val[0], val[1], val[2], val[3]]));
                dpc = Some(u32::from_be_bytes([val[4], val[5], val[6], val[7]]));
                let user_data = &val[12..];
                if user_data != [0x00, 0x00, 0x00, 0x00] {
                    residual.extend_from_slice(user_data);
                }
            }
            _ => {
                if msg_class == 1 && msg_type == 1 {
                    return None;
                }
                residual.extend_from_slice(payload.get(pos..padded_end)?);
            }
        }
        pos = padded_end;
    }

    if msg_class == 1 && msg_type == 1 && !saw_pdata {
        return None;
    }

    let mut tokens = String::from("m3ua");
    if msg_class == 3 && msg_type == 1 && routing_ctx.is_some() {
        tokens.push_str(" aspup");
    } else if !(mode_flag == " aspactive" && routing_ctx.is_some() && residual.is_empty()) {
        tokens.push_str(mode_flag);
    }
    if let Some(rctx) = routing_ctx {
        let _ = write!(tokens, " routingctx {rctx}");
    }
    if let (Some(o), Some(d)) = (opc, dpc)
        && (o != 1 || d != 2)
    {
        let _ = write!(tokens, " opc {o} dpc {d}");
    }

    Some(ProtocolDissection {
        protocol: Protocol::M3ua,
        tokens,
        residual_payload: residual,
        explicit_transport: None,
    })
}
