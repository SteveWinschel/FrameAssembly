//! RFC 8915 NTS-KE (`ntske`) reverse decompiler.

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::c_be_u16;
use crate::reverse::{ProtocolDissection, push_if, push_str_if, sd};

/// Dissects an NTS-KE TLS ClientHello (ALPN `ntske/1`) or cleartext RFC 8915 record stream.
pub(crate) fn dissect_ntske(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() >= 10
        && payload.ends_with(&[0x80, 0x00, 0x00, 0x00])
        && payload[2..4] == [0x00, 0x02]
    {
        let hdr = c_be_u16(payload, 0)?;
        let critical = (hdr & 0x8000) != 0;
        let rectype = hdr & 0x7FFF;
        let val = c_be_u16(payload, 4)?;
        let mut t = String::from("ntske rawrecord");
        if !critical {
            t.push_str(" critical 0");
        }
        push_if(&mut t, "rectype", rectype, 1);
        if rectype == 4 {
            push_if(&mut t, "aead", val, 15);
        } else {
            push_if(&mut t, "nextproto", val, 0);
        }
        return Some(sd(Protocol::Ntske, t, payload[10..].to_vec()));
    }
    if super::tls::is_tls_signature(payload)
        && let Some(d) = super::tls::dissect_tls(payload)
        && d.tokens.contains("alpn \"ntske/1\"")
    {
        let mut t = String::from("ntske");
        if let Some(rest) = d.tokens.split(" sni \"").nth(1)
            && let Some((sni, _)) = rest.split_once('"')
        {
            push_str_if(&mut t, "sni", sni, "");
        }
        return Some(sd(Protocol::Ntske, t, d.residual_payload));
    }
    None
}
