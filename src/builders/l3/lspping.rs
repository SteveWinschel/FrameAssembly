//! MPLS LSP Ping (RFC 8029) Layer 3 wire builder.
//!
//! Synthesizes RFC 8029 MPLS Label Switched Path Echo Request (`1`) and Echo Reply (`2`)
//! packets over UDP port `3503`. Builds the 32-byte RFC 8029 Version `1` fixed Echo header
//! (`msg_type`, `replymode`, `returncode`, Sender's `handle`, `seqnum`, zeroed timestamps)
//! followed by a Target FEC Stack TLV (`Type = 1`) carrying an LDP IPv4 (`Sub-Type = 1`) or
//! LDP IPv6 (`Sub-Type = 2`) prefix sub-TLV.
//!
//! Canonical `.frasm` syntax:
//! `a -> b lspping [request | reply] [replymode <u8>] [returncode <u8>] [handle <u64>] [seqnum <u32>] [fec <ip>]`

use alloc::vec::Vec;
use core::net::{IpAddr, Ipv4Addr};

use crate::ast::LsppingSpec;
use crate::builders::WireContext;

/// Builds an RFC 8029 MPLS LSP Ping UDP payload and returns `(bytes, 3503)`.
pub fn build_lspping_payload(
    _ctx: &WireContext,
    spec: &LsppingSpec,
    payload: &[u8],
) -> (Vec<u8>, u16) {
    let msg_type: u8 = if spec.msg_type == Some("reply") { 2 } else { 1 };
    let reply_mode = spec.reply_mode.unwrap_or(2);
    let return_code = spec.return_code.unwrap_or(0);
    let handle = (spec.handle.unwrap_or(1) & 0xFFFF_FFFF) as u32;
    let seq_num = spec.seq_num.unwrap_or(1);
    let fec_ip = spec.fec.unwrap_or(IpAddr::V4(Ipv4Addr::new(10, 1, 1, 0)));

    let mut out = Vec::with_capacity(64 + payload.len());
    // 32-byte RFC 8029 MPLS Echo Header: Ver=1, GlobalFlags=0, MsgType, ReplyMode, ReturnCode, Subcode=0.
    out.extend_from_slice(&1_u16.to_be_bytes());
    out.extend_from_slice(&0_u16.to_be_bytes());
    out.push(msg_type);
    out.push(reply_mode);
    out.push(return_code);
    out.push(0x00); // Return Subcode
    out.extend_from_slice(&handle.to_be_bytes());
    out.extend_from_slice(&seq_num.to_be_bytes());
    out.extend_from_slice(&[0u8; 16]); // Timestamp Sent (8B) + Timestamp Received (8B)

    // Target FEC Stack TLV (Type = 1).
    match fec_ip {
        IpAddr::V4(v4) => {
            out.extend_from_slice(&1_u16.to_be_bytes()); // Type 1: Target FEC Stack
            out.extend_from_slice(&12_u16.to_be_bytes()); // Sub-TLV length = 12 bytes
            out.extend_from_slice(&1_u16.to_be_bytes()); // Sub-Type 1: LDP IPv4 prefix
            out.extend_from_slice(&5_u16.to_be_bytes()); // Value length = 5 bytes
            out.extend_from_slice(&v4.octets());
            out.push(24); // Prefix length /24
            out.extend_from_slice(&[0u8; 3]); // 4-byte alignment padding
        }
        IpAddr::V6(v6) => {
            out.extend_from_slice(&1_u16.to_be_bytes()); // Type 1: Target FEC Stack
            out.extend_from_slice(&24_u16.to_be_bytes()); // Sub-TLV length = 24 bytes
            out.extend_from_slice(&2_u16.to_be_bytes()); // Sub-Type 2: LDP IPv6 prefix
            out.extend_from_slice(&17_u16.to_be_bytes()); // Value length = 17 bytes
            out.extend_from_slice(&v6.octets());
            out.push(128); // Prefix length /128
            out.extend_from_slice(&[0u8; 3]); // 4-byte alignment padding
        }
    }

    if !payload.is_empty() {
        out.extend_from_slice(payload);
    }
    (out, 3503)
}
