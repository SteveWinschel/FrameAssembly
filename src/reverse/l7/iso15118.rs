//! ISO 15118 V2GTP & SDP (`iso15118`) reverse decompiler.
//!
//! Standard: ISO 15118-2:2014 §7.8 (<https://www.iso.org/standard/55366.html>).

use alloc::string::String;
use core::fmt::Write as _;
use core::net::Ipv6Addr;

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;
use crate::reverse::carriers::{c_be_u16, c_be_u32, push_bytes_if};

/// Attempts to dissect an `iso15118` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_iso15118(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 8 {
        return None;
    }
    let v2gver = *payload.first()?;
    let invver = *payload.get(1)?;
    if v2gver != 1 || invver != !v2gver {
        return None;
    }
    let paytype = c_be_u16(payload, 2)?;
    let paylen = usize::try_from(c_be_u32(payload, 4)?).ok()?;
    let end = if paytype == 0x9000 && paylen != 2 && payload.len() >= 10 {
        10usize
    } else {
        8usize.checked_add(paylen)?
    };
    if end > payload.len() {
        return None;
    }

    let mut out = String::from("iso15118");
    match paytype {
        0x9000 => {
            if paylen != 2 {
                let _ = write!(out, " paylen {paylen}");
            }
            let secproto = *payload.get(8)?;
            let transproto = *payload.get(9)?;
            if secproto != 0x10 {
                let _ = write!(out, " secproto 0x{secproto:02x}");
            }
            if transproto != 0x00 {
                let _ = write!(out, " transproto 0x{transproto:02x}");
            }
        }
        0x9001 => {
            if paylen != 20 {
                return None;
            }
            out.push_str(" paytype 0x9001");
            let ip_bytes = payload.get(8..24)?;
            let mut arr = [0u8; 16];
            arr.copy_from_slice(ip_bytes);
            let seccip = Ipv6Addr::from(arr);
            let seccport = c_be_u16(payload, 24)?;
            let secproto = *payload.get(26)?;
            let transproto = *payload.get(27)?;
            if seccip != Ipv6Addr::UNSPECIFIED {
                let _ = write!(out, " seccip {seccip}");
            }
            if seccport != 15118 {
                let _ = write!(out, " seccport {seccport}");
            }
            if secproto != 0x10 {
                let _ = write!(out, " secproto 0x{secproto:02x}");
            }
            if transproto != 0x00 {
                let _ = write!(out, " transproto 0x{transproto:02x}");
            }
        }
        0x8001 => {
            out.push_str(" paytype 0x8001");
            push_bytes_if(&mut out, "exidata", payload.get(8..end)?, &[]);
        }
        _ => return None,
    }

    Some(ProtocolDissection {
        protocol: Protocol::Iso15118,
        tokens: out,
        residual_payload: payload.get(end..).unwrap_or(&[]).to_vec(),
        explicit_transport: None,
    })
}
