//! IEEE 802.11F Inter-AP Protocol (`iapp`) reverse decompiler.
//!
//! Standard: IEEE 802.11F.

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, push_bytes_if, push_flag_if};
use crate::reverse::{ProtocolDissection, format_mac_lower, push_if};
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;

/// Attempts to dissect a `iapp` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_iapp(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 4 {
        return None;
    }
    let version = *payload.first()?;
    let cmd = *payload.get(1)?;
    let pduid = c_be_u16(payload, 2)?;
    let mut tokens = String::from("iapp");
    push_if(&mut tokens, "version", version, 0);
    match cmd {
        0 => {}
        1 => push_flag_if(&mut tokens, "announceresp", true),
        2 => push_flag_if(&mut tokens, "handoverreq", true),
        3 => push_flag_if(&mut tokens, "handoverresp", true),
        other => push_if(&mut tokens, "cmd", other, 0),
    }
    push_if(&mut tokens, "pduid", pduid, 0);

    let tail = payload.get(4..)?;
    if !(tail.len() == 16 && tail.iter().all(|&b| b == 0)) {
        let mut pos = 4usize;
        while pos + 8 <= payload.len() {
            let tag = *payload.get(pos)?;
            let len = *payload.get(pos + 1)?;
            if len != 6 {
                break;
            }
            let &[m0, m1, m2, m3, m4, m5] = payload.get(pos + 2..pos + 8)? else {
                break;
            };
            let mac = [m0, m1, m2, m3, m4, m5];
            match tag {
                0x01 => {
                    let _ = write!(tokens, " stamac {}", format_mac_lower(mac));
                }
                0x02 => {
                    let _ = write!(tokens, " bssid {}", format_mac_lower(mac));
                }
                _ => break,
            }
            pos += 8;
        }
        push_bytes_if(&mut tokens, "pdus", payload.get(pos..)?, &[]);
    }
    Some(ProtocolDissection {
        protocol: Protocol::Iapp,
        tokens,
        residual_payload: Vec::new(),
        explicit_transport: None,
    })
}
