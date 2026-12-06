//! Internet Storage Name Service (iSNS, RFC 4171) Layer 7 wire payload builder.
//!
//! This module serializes [`IsnsSpec`] into RFC 4171 iSNSP packets over TCP or UDP port `3205`.
//! Every PDU begins with the 12-byte big-endian header (`version = 0x0001`, `function_id` with
//! optional `0x8000` response bit, `pdu_length`, `flags = 0x0C00`, `txid`, `seqid`), a 4-byte
//! response status on replies, and a 4-byte-aligned `iSCSI Name` attribute TLV (`tag = 32`).

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::*;
use crate::builders::WireContext;

/// Appends a 4-byte-aligned NUL-terminated iSNS attribute TLV `(tag_u32, len_u32, value)`.
fn push_isns_str_tlv(out: &mut Vec<u8>, tag: u32, raw: &str) {
    let decoded = crate::parser::unescape_string(raw).unwrap_or_else(|_| String::from(raw));
    let mut bytes = decoded.as_bytes();
    if let Some(nul) = bytes.iter().position(|&b| b == 0) {
        bytes = &bytes[..nul];
    }
    let raw_len = bytes.len() + 1;
    let pad = (4 - (raw_len % 4)) % 4;
    let padded_len = (raw_len + pad) as u32;
    out.extend_from_slice(&tag.to_be_bytes());
    out.extend_from_slice(&padded_len.to_be_bytes());
    out.extend_from_slice(bytes);
    out.push(0x00);
    out.resize(out.len() + pad, 0);
}

/// Builds an RFC 4171 iSNS iSNSP PDU payload from `spec` and optional `payload_bytes`.
pub fn build_isns_payload(
    _ctx: &WireContext,
    spec: &IsnsSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let base_fn: u16 = if spec.is_dev_attr_qry {
        0x0002
    } else if spec.is_dev_get_next {
        0x0003
    } else if spec.is_scn {
        0x0008
    } else {
        let _ = spec.is_dev_attr_reg;
        0x0001
    };
    let func_id = if spec.is_response {
        base_fn | 0x8000
    } else {
        base_fn
    };
    let txid = spec.txid.unwrap_or(1);

    let mut body = Vec::with_capacity(64);
    if spec.is_response {
        body.extend_from_slice(&0u32.to_be_bytes());
    }
    let name = spec.iscsi_name.unwrap_or("iqn.2026-01.org.example:target1");
    push_isns_str_tlv(&mut body, 32, name);
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }

    let pdu_len = body.len().min(u16::MAX as usize) as u16;
    let mut out = Vec::with_capacity(12 + body.len());
    out.extend_from_slice(&0x0001u16.to_be_bytes());
    out.extend_from_slice(&func_id.to_be_bytes());
    out.extend_from_slice(&pdu_len.to_be_bytes());
    out.extend_from_slice(&0x0C00u16.to_be_bytes());
    out.extend_from_slice(&txid.to_be_bytes());
    out.extend_from_slice(&0x0000u16.to_be_bytes());
    out.extend_from_slice(&body);
    out
}
