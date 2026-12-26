//! Lenbrook Service Discovery Protocol (LSDP) (`lsdp`) reverse decompiler.
//!
//! Standard: Lenbrook BluOS Service Discovery (UDP `11430`).

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_if, push_str_if, sd};
use alloc::string::{String, ToString};
use core::net::Ipv4Addr;

/// Formats an LSDP message type byte.
fn msgtype_name(val: u8) -> String {
    match val {
        b'Q' => String::from("query"),
        b'A' => String::from("announce"),
        b'R' => String::from("delete"),
        other => other.to_string(),
    }
}

/// Attempts to dissect an `lsdp` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_lsdp(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 7 || payload.get(1..5) != Some(b"LSDP") {
        return None;
    }
    let hdrlen = *payload.first()?;
    let version = *payload.get(5)?;
    let b6 = *payload.get(6)?;

    let mut t = String::from("lsdp");
    push_if(&mut t, "hdrlen", hdrlen, 6);
    push_if(&mut t, "version", version, 1);

    if b6 == 0x00 && payload.len() >= 7 {
        return Some(sd(
            Protocol::Lsdp,
            t,
            payload.get(7..).unwrap_or(&[]).to_vec(),
        ));
    }
    let count = *payload.get(7)?;
    let mt = msgtype_name(b6);
    push_str_if(&mut t, "msgtype", &mt, "query");
    push_if(&mut t, "count", count, 0);
    let mut end = 8usize;
    if payload.len() >= 10 {
        push_if(&mut t, "classid", c_be_u16(payload, 8)?, 1);
        end = 10;
        if let Some(&nlen_u8) = payload.get(10) {
            let nlen = usize::from(nlen_u8);
            let nend = 11usize.checked_add(nlen)?;
            let nbytes = payload.get(11..nend);
            if payload.len() >= nend + 5
                && let Some(nb) = nbytes
                && let Ok(nid) = core::str::from_utf8(nb)
                && nid.bytes().all(|b| b.is_ascii_graphic() || b == b' ')
            {
                push_str_if(&mut t, "nodeid", nid, "");
                let ip_b: [u8; 4] = payload.get(nend..nend + 4)?.try_into().ok()?;
                let ip = Ipv4Addr::from(ip_b);
                if ip != Ipv4Addr::UNSPECIFIED {
                    push_str_if(&mut t, "addr", &ip.to_string(), "");
                }
                let tcnt = *payload.get(nend + 4)?;
                end = nend + 5;
                if tcnt == 1
                    && let Some(&kl) = payload.get(end)
                {
                    let k_end = end + 1 + usize::from(kl);
                    if let (Some(kb), Some(&vl)) = (payload.get(end + 1..k_end), payload.get(k_end))
                    {
                        let v_end = k_end + 1 + usize::from(vl);
                        if let (Ok(ks), Some(vb)) =
                            (core::str::from_utf8(kb), payload.get(k_end + 1..v_end))
                            && ks.bytes().all(|b| b.is_ascii_graphic() || b == b' ')
                            && let Ok(vs) = core::str::from_utf8(vb)
                            && vs.bytes().all(|b| b.is_ascii_graphic() || b == b' ')
                        {
                            push_str_if(&mut t, "txtkey", ks, "");
                            push_str_if(&mut t, "txtval", vs, "");
                            end = v_end;
                        }
                    }
                }
            } else {
                push_bytes_if(&mut t, "data", payload.get(10..)?, &[]);
                end = payload.len();
            }
        }
    }

    Some(sd(
        Protocol::Lsdp,
        t,
        payload.get(end..).unwrap_or(&[]).to_vec(),
    ))
}
