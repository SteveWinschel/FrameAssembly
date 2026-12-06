//! Control And Provisioning of Wireless Access Points (CAPWAP, RFC 5415) Layer 3 wire builder.
//!
//! Serializes a [`CapwapSpec`] into an RFC 5415 CAPWAP packet over UDP control port `5246` (or
//! UDP data tunnel port `5247` when `data` is active). Emits the 8-byte CAPWAP preamble/transport
//! header (`preamble = 0x00`, `hlen = 2`) followed either by an 8-byte Control Header (`msgtype`,
//! `seqnum`) and WTP Name TLV `45`, or by an inner Ethernet payload for `data` frames.

use crate::ast::*;
use alloc::vec::Vec;

/// Builds an RFC 5415 CAPWAP control or data payload and returns `(bytes, dst_port)`.
pub fn build_capwap_payload(spec: &CapwapSpec, payload: &[u8]) -> (Vec<u8>, u16) {
    let is_data = spec.is_data || matches!(spec.msg_type, Some("data"));
    let mut out = Vec::with_capacity(64 + payload.len());

    // CAPWAP Preamble + 8-byte transport header
    out.extend_from_slice(&[0x00, 0x10, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00]);

    if is_data {
        if payload.is_empty() {
            out.extend_from_slice(&super::gre::default_overlay_inner_ethernet());
        } else {
            out.extend_from_slice(payload);
        }
        return (out, 5247);
    }

    let mtype = spec
        .msg_type_num
        .unwrap_or(match spec.msg_type.unwrap_or("discoveryreq") {
            "discoveryresp" => 2,
            "joinreq" => 3,
            "joinresp" => 4,
            "echoreq" => 13,
            "echoresp" => 14,
            _ => 1, // Discovery Request
        });
    let seq_num = spec.seq_num.unwrap_or(1);
    let wtp_name = spec.wtp_name.unwrap_or("wtp1");
    let name_bytes = wtp_name.as_bytes();
    let elem_len = 4 + name_bytes.len();
    let ctrl_len = u16::try_from(3usize.saturating_add(elem_len)).unwrap_or(u16::MAX);

    // 8-byte CAPWAP Control Header
    out.extend_from_slice(&mtype.to_be_bytes());
    out.push(seq_num);
    out.extend_from_slice(&ctrl_len.to_be_bytes());
    out.push(0x00); // Flags

    // Message Element Type 45: WTP Name
    out.extend_from_slice(&45_u16.to_be_bytes());
    out.extend_from_slice(&(name_bytes.len() as u16).to_be_bytes());
    out.extend_from_slice(name_bytes);

    if !payload.is_empty() {
        out.extend_from_slice(payload);
    }

    (out, 5246)
}
