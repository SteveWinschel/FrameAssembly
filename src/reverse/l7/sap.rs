//! Session Announcement Protocol (SAP/SDP) (`sap`) reverse decompiler.
//!
//! Standard: RFC 2974 / RFC 4566 (UDP `9875`).

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, push_bool_if};
use crate::reverse::{ProtocolDissection, push_if, push_str_if, sd};
use alloc::string::{String, ToString};
use core::net::{Ipv4Addr, Ipv6Addr};

/// Attempts to dissect a `sap` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_sap(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 8 || payload.first().is_none_or(|b| (b >> 5) != 1) {
        return None;
    }
    let b0 = *payload.first()?;
    let version = (b0 >> 5) & 0x07;
    let is_v6 = (b0 & 0x10) != 0;
    let deletion = (b0 & 0x04) != 0;
    let encrypted = (b0 & 0x02) != 0;
    let compressed = (b0 & 0x01) != 0;
    let auth_words = usize::from(*payload.get(1)?);
    let msgidhash = c_be_u16(payload, 2)?;
    let addr_len = if is_v6 { 16usize } else { 4usize };
    let after_addr = 4usize.checked_add(addr_len)?;
    let origin_bytes = payload.get(4..after_addr)?;
    let originip = if is_v6 {
        let o: [u8; 16] = origin_bytes.try_into().ok()?;
        Ipv6Addr::from(o).to_string()
    } else {
        let o: [u8; 4] = origin_bytes.try_into().ok()?;
        Ipv4Addr::from(o).to_string()
    };

    let mime_start = after_addr.checked_add(auth_words.checked_mul(4)?)?;
    let mime_rel = payload.get(mime_start..)?.iter().position(|&b| b == 0)?;
    let mime = core::str::from_utf8(payload.get(mime_start..mime_start + mime_rel)?).ok()?;
    let sdp_start = mime_start + mime_rel + 1;
    let sdp_bytes = payload.get(sdp_start..)?;
    let sdp_text = core::str::from_utf8(sdp_bytes).ok()?;

    let mut t = String::from("sap");
    push_if(&mut t, "version", version, 1);
    push_bool_if(&mut t, "ipv6addr", is_v6, false);
    push_bool_if(&mut t, "deletion", deletion, false);
    push_bool_if(&mut t, "encrypted", encrypted, false);
    push_bool_if(&mut t, "compressed", compressed, false);
    push_if(&mut t, "msgidhash", msgidhash, 0x1234);
    push_str_if(&mut t, "originip", &originip, "10.0.0.1");
    push_str_if(&mut t, "mimetype", mime, "application/sdp");

    // Extract standard SDP fields if the body matches the structured template.
    let mut s_name = None;
    let mut group_ip = None;
    let mut media_port = None;
    let mut rtpmap = None;
    let mut line_count = 0usize;
    for line in sdp_text.split("\r\n").filter(|l| !l.is_empty()) {
        line_count += 1;
        if let Some(v) = line.strip_prefix("s=") {
            s_name = Some(v);
        } else if let Some(v) = line.strip_prefix("c=IN IP4 ") {
            group_ip = v.split('/').next();
        } else if let Some(v) = line.strip_prefix("m=audio ") {
            media_port = v.split(' ').next().and_then(|p| p.parse::<u16>().ok());
        } else if let Some(v) = line.strip_prefix("a=rtpmap:") {
            rtpmap = Some(v);
        }
    }

    if line_count == 7
        && let (Some(sn), Some(gp), Some(mp), Some(rm)) = (s_name, group_ip, media_port, rtpmap)
    {
        push_str_if(&mut t, "sessionname", sn, "Test Stream");
        push_str_if(&mut t, "groupip", gp, "239.69.1.1");
        push_if(&mut t, "mediaport", mp, 5004);
        push_str_if(&mut t, "rtpmap", rm, "96 L24/48000/2");
    } else if !sdp_text.is_empty() {
        push_str_if(&mut t, "sdp", sdp_text, "");
    }

    Some(sd(Protocol::Sap, t, alloc::vec![]))
}
