//! MPLS LSP Ping (`lspping`, RFC 8029) Layer 3 PCAP-to-`.frasm` decompiler.
//!
//! This module implements the fuzz-safe PCAP and PCAPNG decompiler for RFC 8029 Multiprotocol
//! Label Switching (MPLS) LSP Ping (`lspping`) packets carried over UDP port `3503`. Validates
//! the 32-byte Version `1` MPLS Echo header and Target FEC Stack TLV (`Type = 1`), decodes
//! `request` / `reply`, `replymode`, `returncode`, `handle`, `seqnum`, and `fec` IP prefix,
//! elides default values, and preserves trailing bytes cleanly in `residual_payload`.

use alloc::string::String;
use core::fmt::Write as _;
use core::net::{IpAddr, Ipv4Addr};

use crate::ast::Protocol;
use crate::reverse::{ProtocolDissection, be_u16, be_u32, ipv4_at, ipv6_at, push_if, sd};

/// Decompiles an RFC 8029 `lspping` UDP payload (`port == 3503`) into [`ProtocolDissection`].
pub(crate) fn dissect_lspping(b: &[u8]) -> Option<ProtocolDissection> {
    if b.len() < 32 || be_u16(b, 0) != 1 || !matches!(b[4], 1 | 2) {
        return None;
    }

    let msg_kw = if b[4] == 2 { "reply" } else { "request" };
    let reply_mode = b[5];
    let return_code = b[6];
    let handle = u64::from(be_u32(b, 8));
    let seq_num = be_u32(b, 12);

    let mut fec_ip: Option<IpAddr> = None;
    let mut pos = 32usize;
    while pos + 4 <= b.len() {
        let tlv_type = be_u16(b, pos);
        let tlv_len = usize::from(be_u16(b, pos + 2));
        let padded_len = (tlv_len + 3) & !3;
        let next = pos.checked_add(4)?.checked_add(padded_len)?;
        if next > b.len() {
            break;
        }
        if tlv_type == 1 && fec_ip.is_none() && tlv_len >= 8 {
            let sub = b.get(pos + 4..pos + 4 + tlv_len)?;
            if sub.len() >= 8 {
                let sub_type = be_u16(sub, 0);
                let sub_len = usize::from(be_u16(sub, 2));
                if sub_type == 1 && sub_len >= 5 && sub.len() >= 9 {
                    fec_ip = Some(IpAddr::V4(ipv4_at(sub, 4)));
                } else if sub_type == 2 && sub_len >= 17 && sub.len() >= 21 {
                    fec_ip = Some(IpAddr::V6(ipv6_at(sub, 4)));
                }
            }
        }
        pos = next;
    }

    let mut tokens = String::from("lspping");
    if msg_kw != "request" {
        tokens.push(' ');
        tokens.push_str(msg_kw);
    }
    push_if(&mut tokens, "replymode", reply_mode, 2);
    push_if(&mut tokens, "returncode", return_code, 0);
    push_if(&mut tokens, "handle", handle, 1);
    push_if(&mut tokens, "seqnum", seq_num, 1);
    if let Some(ip) = fec_ip
        && ip != IpAddr::V4(Ipv4Addr::new(10, 1, 1, 0))
    {
        let _ = write!(tokens, " fec {ip}");
    }

    let residual = b.get(pos..)?.to_vec();
    Some(sd(Protocol::Lspping, tokens, residual))
}
