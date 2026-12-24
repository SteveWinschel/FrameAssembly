//! BitTorrent Local Service Discovery (`lsd`) reverse decompiler.
//!
//! Standard: BitTorrent BEP 14 (Local Service Discovery).

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::Protocol;
use crate::reverse::carriers::push_bytes_if;
use crate::reverse::l7::split_crlf_headers;
use crate::reverse::{ProtocolDissection, push_if, push_str_if, sd};

/// Parses a contiguous ASCII hex string into raw bytes.
fn decode_hex(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    let mut out = Vec::with_capacity(s.len() / 2);
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let pair = core::str::from_utf8(bytes.get(i..i + 2)?).ok()?;
        out.push(u8::from_str_radix(pair, 16).ok()?);
        i += 2;
    }
    Some(out)
}

/// Attempts to dissect an `lsd` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_lsd(payload: &[u8]) -> Option<ProtocolDissection> {
    if !payload.starts_with(b"BT-SEARCH * HTTP/1.1\r\n") {
        return None;
    }
    let (hdrs, body) = split_crlf_headers(payload)?;
    let mut t = String::from("lsd");
    for line in hdrs.split("\r\n").skip(1) {
        if let Some(v) = line.strip_prefix("Host: ") {
            push_str_if(&mut t, "hosthdr", v.trim(), "239.192.152.143:6771");
        } else if let Some(v) = line.strip_prefix("Port: ") {
            push_if(&mut t, "port", v.trim().parse::<u16>().ok()?, 6881);
        } else if let Some(v) = line.strip_prefix("Infohash: ") {
            let ih = decode_hex(v.trim())?;
            push_bytes_if(
                &mut t,
                "infohash",
                &ih,
                crate::builders::l7::lsd::DEFAULT_INFOHASH,
            );
        } else if let Some(v) = line
            .strip_prefix("cookie: ")
            .or_else(|| line.strip_prefix("Cookie: "))
        {
            push_str_if(&mut t, "cookie", v.trim(), "");
        }
    }
    Some(sd(Protocol::Lsd, t, body.to_vec()))
}
