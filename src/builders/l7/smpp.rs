//! Short Message Peer-to-Peer (SMPP v3.4) Layer 7 wire payload builder.
//!
//! This module serializes [`SmppSpec`] into an SMPP v3.4 TCP PDU targeting port `2775`. Every
//! frame begins with the 16-byte big-endian header (`command_length`, `command_id`,
//! `command_status`, `sequence_number`) followed by command-specific COctet string fields for
//! `bind_transceiver`, `submit_sm`, `deliver_sm`, `enquire_link`, and `unbind` requests or their
//! `0x8000_0000` response counterparts, ensuring `command_length == len`.

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::*;
use crate::builders::WireContext;

/// Resolved SMPP v3.4 command category prior to applying the response bit.
#[derive(Copy, Clone, PartialEq, Eq)]
enum SmppKind {
    /// ESME session bind (`0x0000_0009`).
    BindTransceiver,
    /// MO/MT submit (`0x0000_0004`).
    SubmitSm,
    /// SMSC deliver (`0x0000_0005`).
    DeliverSm,
    /// Keepalive probe (`0x0000_0015`).
    EnquireLink,
    /// Session teardown (`0x0000_0006`).
    Unbind,
}

/// Resolves [`SmppSpec`] command flags and modifier presence into an [`SmppKind`].
fn resolve_smpp_kind(spec: &SmppSpec<'_>, payload_bytes: &[u8]) -> SmppKind {
    if spec.is_bind_transceiver {
        SmppKind::BindTransceiver
    } else if spec.is_submit_sm {
        SmppKind::SubmitSm
    } else if spec.is_deliver_sm {
        SmppKind::DeliverSm
    } else if spec.is_unbind {
        SmppKind::Unbind
    } else if spec.is_enquire_link {
        SmppKind::EnquireLink
    } else if spec.src_addr.is_some()
        || spec.dst_addr.is_some()
        || spec.message.is_some()
        || !payload_bytes.is_empty()
    {
        SmppKind::SubmitSm
    } else if spec.system_id.is_some() {
        SmppKind::BindTransceiver
    } else {
        SmppKind::EnquireLink
    }
}

/// Unescapes a `.frasm` string and truncates it safely to at most `max_bytes` without interior NULs.
fn unescape_bounded(raw: &str, max_bytes: usize) -> Vec<u8> {
    let decoded = crate::parser::unescape_string(raw).unwrap_or_else(|_| String::from(raw));
    let mut end = decoded.len().min(max_bytes);
    while end > 0 && !decoded.is_char_boundary(end) {
        end -= 1;
    }
    let slice = &decoded.as_bytes()[..end];
    let nul_pos = slice.iter().position(|&b| b == 0).unwrap_or(slice.len());
    slice[..nul_pos].to_vec()
}

/// Appends a NUL-terminated SMPP COctet string bounded to `max_bytes` (excluding trailing NUL).
fn push_cstr(out: &mut Vec<u8>, raw: &str, max_bytes: usize) {
    let bytes = unescape_bounded(raw, max_bytes);
    out.extend_from_slice(&bytes);
    out.push(0x00);
}

/// Builds an SMPP v3.4 PDU payload whose 4-byte `command_length` matches the full slice length.
pub fn build_smpp_payload(
    _ctx: &WireContext,
    spec: &SmppSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let kind = resolve_smpp_kind(spec, payload_bytes);
    let base_cmd = match kind {
        SmppKind::BindTransceiver => 0x0000_0009u32,
        SmppKind::SubmitSm => 0x0000_0004u32,
        SmppKind::DeliverSm => 0x0000_0005u32,
        SmppKind::EnquireLink => 0x0000_0015u32,
        SmppKind::Unbind => 0x0000_0006u32,
    };
    let cmd_id = if spec.is_response {
        base_cmd | 0x8000_0000
    } else {
        base_cmd
    };
    let status = spec.status.unwrap_or(0);
    let seq_num = spec.seq_num.unwrap_or(1);

    let mut out = Vec::with_capacity(64);
    out.extend_from_slice(&[0u8; 4]);
    out.extend_from_slice(&cmd_id.to_be_bytes());
    out.extend_from_slice(&status.to_be_bytes());
    out.extend_from_slice(&seq_num.to_be_bytes());

    match (kind, spec.is_response) {
        (SmppKind::BindTransceiver, false) => {
            push_cstr(&mut out, spec.system_id.unwrap_or("esme"), 15);
            push_cstr(&mut out, "pass", 8);
            push_cstr(&mut out, "", 12);
            out.push(0x34);
            out.push(0x00);
            out.push(0x00);
            out.push(0x00);
        }
        (SmppKind::BindTransceiver, true) => {
            if status == 0 || spec.system_id.is_some() {
                push_cstr(&mut out, spec.system_id.unwrap_or("smsc"), 15);
            }
        }
        (SmppKind::SubmitSm | SmppKind::DeliverSm, false) => {
            out.push(0x00);
            out.push(0x00);
            out.push(0x00);
            let default_src = if kind == SmppKind::SubmitSm {
                "1001"
            } else {
                "2002"
            };
            let default_dst = if kind == SmppKind::SubmitSm {
                "2002"
            } else {
                "1001"
            };
            push_cstr(&mut out, spec.src_addr.unwrap_or(default_src), 20);
            out.push(0x00);
            out.push(0x00);
            push_cstr(&mut out, spec.dst_addr.unwrap_or(default_dst), 20);
            out.extend_from_slice(&[0x00; 3]);
            out.push(0x00);
            out.push(0x00);
            out.extend_from_slice(&[0x00; 4]);
            let msg_bytes = if let Some(msg) = spec.message {
                unescape_bounded(msg, 254)
            } else if !payload_bytes.is_empty() {
                payload_bytes[..payload_bytes.len().min(254)].to_vec()
            } else {
                b"hello".to_vec()
            };
            out.push(msg_bytes.len() as u8);
            out.extend_from_slice(&msg_bytes);
        }
        (SmppKind::SubmitSm | SmppKind::DeliverSm, true) => {
            if let Some(msg) = spec.message {
                push_cstr(&mut out, msg, 64);
            } else if status == 0 {
                let default_id = if kind == SmppKind::SubmitSm { "1" } else { "" };
                push_cstr(&mut out, default_id, 64);
            } else {
                out.push(0x00);
            }
        }
        (SmppKind::EnquireLink | SmppKind::Unbind, _) => {
            if !payload_bytes.is_empty() {
                out.extend_from_slice(payload_bytes);
            }
        }
    }

    let total_len = out.len() as u32;
    out[0..4].copy_from_slice(&total_len.to_be_bytes());
    out
}
