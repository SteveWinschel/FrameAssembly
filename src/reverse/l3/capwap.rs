//! Control And Provisioning of Wireless Access Points (CAPWAP, RFC 5415) decompiler.
//!
//! This module implements the fuzz-safe PCAP and PCAPNG decompiler for RFC 5415 CAPWAP (`capwap`)
//! packets carried over UDP control port `5246` and UDP data port `5247`. It decodes the 8-byte
//! transport header, data-channel inner Ethernet frames (`capwap data`), control message types
//! (`discoveryreq`, `discoveryresp`, `joinreq`, `joinresp`, `echoreq`, `echoresp`, `msgtype`),
//! `seqnum`, and WTP Name TLV `45`.

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::Protocol;
use crate::reverse::l3::is_default_overlay_inner;
use crate::reverse::{ProtocolDissection, be_u16, be_u32, push_if, push_str_if, sd};

/// Decompiles an RFC 5415 `capwap` UDP payload (ports `5246` / `5247`) into [`ProtocolDissection`].
pub(crate) fn dissect_capwap(b: &[u8], is_data_port: bool) -> Option<ProtocolDissection> {
    if b.len() < 8 || (b[0] >> 4) != 0 {
        return None;
    }
    let hlen = usize::from((b[1] >> 3) & 0x1F) * 4;
    if hlen < 8 || hlen > b.len() {
        return None;
    }

    if is_data_port {
        let inner = b.get(hlen..).unwrap_or(&[]);
        let rem = if is_default_overlay_inner(inner) {
            Vec::new()
        } else {
            inner.to_vec()
        };
        return Some(sd(Protocol::Capwap, String::from("capwap data"), rem));
    }

    if b.len() < hlen + 8 {
        return None;
    }
    let mtype = be_u32(b, hlen);
    let seq_num = *b.get(hlen + 4)?;
    let ctrl_len = usize::from(be_u16(b, hlen + 5));
    let ctrl_end = hlen.saturating_add(5).saturating_add(ctrl_len).min(b.len());

    let mut pos = hlen + 8;
    let mut wtp_name: Option<&str> = None;
    while pos + 4 <= ctrl_end {
        let etype = be_u16(b, pos);
        let elen = usize::from(be_u16(b, pos + 2));
        let next = match pos.checked_add(4).and_then(|v| v.checked_add(elen)) {
            Some(v) if v <= ctrl_end => v,
            _ => break,
        };
        if etype == 45 && wtp_name.is_none() {
            wtp_name = b
                .get(pos + 4..next)
                .and_then(|s| core::str::from_utf8(s).ok());
        }
        pos = next;
    }

    let mut t = String::from("capwap");
    match mtype {
        1 => {}
        2 => t.push_str(" discoveryresp"),
        3 => t.push_str(" joinreq"),
        4 => t.push_str(" joinresp"),
        13 => t.push_str(" echoreq"),
        14 => t.push_str(" echoresp"),
        other => push_if(&mut t, "msgtype", other, 0),
    }
    push_if(&mut t, "seqnum", seq_num, 1);
    if let Some(wn) = wtp_name {
        push_str_if(&mut t, "wtpname", wn, "wtp1");
    }

    let rem = b.get(pos.min(b.len())..).unwrap_or(&[]).to_vec();
    Some(sd(Protocol::Capwap, t, rem))
}
