//! Gemini Protocol (TLS 1.3 ALPN) (`gemini`) reverse decompiler.
//!
//! Standard: Project Gemini Specification (<https://geminiprotocol.net/docs/specification.gmi>).

use alloc::string::String;

use crate::ast::Protocol;
use crate::builders::l7::gemini::{CLIENT_RANDOM, TLS_EXT_TAIL};
use crate::reverse::carriers::c_be_u16;
use crate::reverse::{ProtocolDissection, push_hex, push_if, push_str_if, sd};

/// Attempts to dissect a `gemini` TLS 1.3 ClientHello or cleartext response.
pub(crate) fn dissect_gemini(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() >= 5 && *payload.first()? == 0x16 {
        let rec_ver = c_be_u16(payload, 1)?;
        let rec_len = usize::from(c_be_u16(payload, 3)?);
        let rec_end = 5usize.checked_add(rec_len)?;
        if rec_end > payload.len() || *payload.get(5)? != 0x01 {
            return None;
        }
        let hs_ver = c_be_u16(payload, 9)?;
        if payload.get(11..43) != Some(CLIENT_RANDOM)
            || payload.get(43..46) != Some(&[0x00, 0x00, 0x04])
        {
            return None;
        }
        let cs = c_be_u16(payload, 46)?;
        if payload.get(48..52) != Some(&[0x13, 0x02, 0x01, 0x00]) {
            return None;
        }
        let exts_len = usize::from(c_be_u16(payload, 52)?);
        if 54usize.checked_add(exts_len)? != rec_end || c_be_u16(payload, 54)? != 0x0000 {
            return None;
        }
        let sni_ext_len = usize::from(c_be_u16(payload, 56)?);
        let sni_len = usize::from(c_be_u16(payload, 61)?);
        if sni_ext_len != 5usize.checked_add(sni_len)? {
            return None;
        }
        let sni_end = 63usize.checked_add(sni_len)?;
        let sni = core::str::from_utf8(payload.get(63..sni_end)?).ok()?;
        if c_be_u16(payload, sni_end)? != 0x0010 {
            return None;
        }
        let alpn_ext_len = usize::from(c_be_u16(payload, sni_end.checked_add(2)?)?);
        let alpn_len = usize::from(*payload.get(sni_end.checked_add(6)?)?);
        if alpn_ext_len != 3usize.checked_add(alpn_len)? {
            return None;
        }
        let alpn_start = sni_end.checked_add(7)?;
        let alpn_end = alpn_start.checked_add(alpn_len)?;
        let alpn = core::str::from_utf8(payload.get(alpn_start..alpn_end)?).ok()?;
        let tail_end = alpn_end.checked_add(TLS_EXT_TAIL.len())?;
        if tail_end != rec_end || payload.get(alpn_end..tail_end) != Some(TLS_EXT_TAIL) {
            return None;
        }

        let mut out = String::from("gemini");
        push_str_if(&mut out, "sni", sni, "gem.example.test");
        push_str_if(&mut out, "alpn", alpn, "gemini");
        push_hex(&mut out, "recordversion", u64::from(rec_ver), 0x0301, 4);
        push_hex(&mut out, "handshakeversion", u64::from(hs_ver), 0x0303, 4);
        push_hex(&mut out, "ciphersuite", u64::from(cs), 0x1301, 4);
        return Some(sd(
            Protocol::Gemini,
            out,
            payload.get(rec_end..).unwrap_or(&[]).to_vec(),
        ));
    }

    if payload.len() >= 5 && *payload.get(2)? == b' ' {
        let code_str = core::str::from_utf8(payload.get(0..2)?).ok()?;
        let status = code_str.parse::<u8>().ok()?;
        if !(10..=69).contains(&status) {
            return None;
        }
        let rest = payload.get(3..)?;
        let crlf = rest.windows(2).position(|w| w == b"\r\n")?;
        let meta = core::str::from_utf8(rest.get(..crlf)?).ok()?;
        let mut out = String::from("gemini");
        push_if(&mut out, "status", status, 20);
        push_str_if(&mut out, "meta", meta, "text/gemini");
        if status == 20 && meta == "text/gemini" {
            out.push_str(" status 20");
        }
        return Some(sd(
            Protocol::Gemini,
            out,
            rest.get(crlf + 2..).unwrap_or(&[]).to_vec(),
        ));
    }
    None
}
