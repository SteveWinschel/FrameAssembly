//! Blubster/Piolet MANOLITO (`manolito`) reverse decompiler.
//!
//! Standard: MANOLITO P2P Wire Protocol (UDP 41170).

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;
use core::net::Ipv4Addr;

use crate::ast::Protocol;
use crate::reverse::carriers::c_be_u32;
use crate::reverse::l7::is_printable_ascii_str;
use crate::reverse::{ProtocolDissection, push_if, push_str_if, sd};

/// Attempts to dissect a `manolito` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_manolito(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 20 {
        return None;
    }
    let checksum = c_be_u32(payload, 0)?;
    let seqno = c_be_u32(payload, 4)?;
    let src_bytes: [u8; 4] = payload.get(8..12)?.try_into().ok()?;
    let dst_bytes: [u8; 4] = payload.get(12..16)?.try_into().ok()?;
    let options = c_be_u32(payload, 16)?;
    let srcip = Ipv4Addr::from(src_bytes);
    let dstip = Ipv4Addr::from(dst_bytes);
    let mut t = String::from("manolito");
    push_if(&mut t, "checksum", checksum, 0);
    push_if(&mut t, "seqno", seqno, 1);
    if srcip != crate::builders::l7::manolito::DEFAULT_SRC_IP {
        let mut s = String::new();
        let _ = write!(s, "{srcip}");
        push_str_if(&mut t, "srcip", &s, "10.0.0.1");
    }
    if dstip != crate::builders::l7::manolito::DEFAULT_DST_IP {
        let mut s = String::new();
        let _ = write!(s, "{dstip}");
        push_str_if(&mut t, "dstip", &s, "10.0.0.2");
    }
    push_if(&mut t, "options", options, 0);
    let tail = payload.get(20..)?;
    let residual = if !tail.is_empty()
        && let Some(text) = is_printable_ascii_str(tail)
    {
        push_str_if(&mut t, "text", text, "");
        Vec::new()
    } else {
        tail.to_vec()
    };
    Some(sd(Protocol::Manolito, t, residual))
}
