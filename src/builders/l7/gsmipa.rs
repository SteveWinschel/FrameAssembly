//! GSM ip.access Multiplexing (IPA) (`gsmipa`) wire payload builder.
//!
//! Standard: Osmocom / ip.access A-bis/IP.

use crate::ast::GsmipaSpec;
use crate::builders::WireContext;
use alloc::vec::Vec;

/// Appends an ip.access CCM identity TLV (`len(2B BE), tag, string, NUL`).
fn push_id_tag(out: &mut Vec<u8>, tag: u8, s: &str) {
    let raw = s.as_bytes();
    let tlen = (raw.len() + 2).min(usize::from(u16::MAX)) as u16;
    out.extend_from_slice(&tlen.to_be_bytes());
    out.push(tag);
    out.extend_from_slice(&raw[..(tlen as usize - 2)]);
    out.push(0);
}

/// Builds a `gsmipa` wire payload from `spec` and `payload_bytes`.
pub fn build_gsmipa_payload(
    _ctx: &WireContext<'_>,
    spec: &GsmipaSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let mut streamid = 0xFEu8;
    let mut ccmtype = 0x01u8;
    if spec.ping {
        streamid = 0xFE;
        ccmtype = 0x01;
    }
    if spec.pong {
        streamid = 0xFE;
        ccmtype = 0x02;
    }
    if spec.idget {
        streamid = 0xFE;
        ccmtype = 0x04;
    }
    if spec.idresp {
        streamid = 0xFE;
        ccmtype = 0x05;
    }
    if spec.idack {
        streamid = 0xFE;
        ccmtype = 0x06;
    }
    if spec.rsl {
        streamid = 0x00;
    }
    if spec.oml {
        streamid = 0xFF;
    }
    if spec.osmoext {
        streamid = 0xEE;
    }
    if spec.sccp {
        streamid = 0xFD;
    }
    if let Some(s) = spec.streamid {
        streamid = s;
    }
    if let Some(c) = spec.ccmtype {
        ccmtype = c;
    }

    let mut body = Vec::with_capacity(16 + payload_bytes.len());
    body.extend_from_slice(&[0, 0, streamid]);
    if streamid == 0xEE {
        if let Some(ext) = spec.extproto {
            body.push(ext);
        }
    } else if streamid == 0xFE {
        body.push(ccmtype);
        if let Some(sn) = spec.serialnum {
            push_id_tag(&mut body, 0x00, sn);
        }
        if let Some(un) = spec.unitname {
            push_id_tag(&mut body, 0x01, un);
        }
    }
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    let plen = (body.len() - 3).min(usize::from(u16::MAX)) as u16;
    body[0..2].copy_from_slice(&plen.to_be_bytes());
    body
}
