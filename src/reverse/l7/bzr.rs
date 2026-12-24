//! Bazaar Smart Protocol (`bzr`) reverse decompiler.
//!
//! Standard: Bazaar (bzr) Smart Server Protocol v3 (IANA TCP 4155).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u32, push_bool_if, push_bytes_if, push_flag_if};
use crate::reverse::{ProtocolDissection, push_if, push_str_if};

/// Extracts a `d6:branch<len>:<val>e` bencoded branch entry if exact.
fn parse_bencode_branch(headers: &str) -> Option<&str> {
    let rest = headers.strip_prefix("d6:branch")?;
    let (len_s, after) = rest.split_once(':')?;
    let len = len_s.parse::<usize>().ok()?;
    let val = after.get(..len)?;
    if after.get(len..) == Some("e") {
        Some(val)
    } else {
        None
    }
}

/// Attempts to dissect a `bzr` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_bzr(payload: &[u8]) -> Option<ProtocolDissection> {
    let lf = payload.iter().position(|&b| b == b'\n')?;
    let banner = core::str::from_utf8(payload.get(..lf)?).ok()?;
    if banner.is_empty() || !banner.bytes().all(|b| (0x20..=0x7e).contains(&b)) {
        return None;
    }
    let isresp = banner.starts_with("bzr response ");
    let bzrver: u8 = if banner.starts_with("bzr message 2") || banner.starts_with("bzr response 2")
    {
        2
    } else {
        3
    };
    let default_banner = match (isresp, bzrver) {
        (true, 2) => "bzr response 2 (bzr 1.6)",
        (true, _) => "bzr response 3 (bzr 1.6)",
        (false, 2) => "bzr message 2 (bzr 1.6)",
        (false, _) => "bzr message 3 (bzr 1.6)",
    };

    let hdr_len = usize::try_from(c_be_u32(payload, lf + 1)?).ok()?;
    let hdr_start = lf.checked_add(5)?;
    let hdr_end = hdr_start.checked_add(hdr_len)?;
    let headers = core::str::from_utf8(payload.get(hdr_start..hdr_end)?).ok()?;
    if !headers.starts_with('d') || !headers.ends_with('e') {
        return None;
    }
    let mut pos = hdr_end;

    let mut bodykind = "e";
    let mut arg = "1";
    let mut bodydata: &[u8] = &[];
    let mut bytelen = 0u32;

    if let Some(&k) = payload.get(pos) {
        match k {
            b'o' | b's' => {
                bodykind = if k == b'o' { "o" } else { "s" };
                let alen = usize::try_from(c_be_u32(payload, pos + 1)?).ok()?;
                let astart = pos.checked_add(5)?;
                let aend = astart.checked_add(alen)?;
                arg = core::str::from_utf8(payload.get(astart..aend)?).ok()?;
                pos = aend;
                if payload.get(pos) == Some(&b'b') {
                    let blen = usize::try_from(c_be_u32(payload, pos + 1)?).ok()?;
                    let bstart = pos.checked_add(5)?;
                    let bend = bstart.checked_add(blen)?;
                    bodydata = payload.get(bstart..bend)?;
                    pos = bend;
                }
            }
            b'b' => {
                bodykind = "b";
                let blen = usize::try_from(c_be_u32(payload, pos + 1)?).ok()?;
                let bstart = pos.checked_add(5)?;
                let bend = bstart.checked_add(blen)?;
                bodydata = payload.get(bstart..bend)?;
                bytelen = blen as u32;
                pos = bend;
            }
            b'e' => {
                bodykind = "e";
            }
            _ => return None,
        }
    }

    let endmarker = payload.get(pos) == Some(&b'e');
    if endmarker {
        pos = pos.checked_add(1)?;
    }

    let mut tokens = String::from("bzr");
    push_flag_if(&mut tokens, "isresp", isresp);
    push_if(&mut tokens, "bzrver", bzrver, 3);
    push_str_if(&mut tokens, "banner", banner, default_banner);
    if let Some(branch) = parse_bencode_branch(headers) {
        push_str_if(&mut tokens, "branch", branch, "");
    } else {
        push_str_if(&mut tokens, "headers", headers, "de");
    }
    push_str_if(&mut tokens, "bodykind", bodykind, "o");
    if bodykind == "b" {
        if !bodydata.is_empty() && bodydata.iter().all(|&b| b == 0) {
            push_if(&mut tokens, "bytelen", bytelen, 0);
        } else {
            push_bytes_if(&mut tokens, "bodydata", bodydata, &[]);
        }
    } else if bodykind != "e" {
        push_str_if(&mut tokens, "arg", arg, "1");
        push_bytes_if(&mut tokens, "bodydata", bodydata, &[]);
    }
    push_bool_if(&mut tokens, "endmarker", endmarker, true);

    Some(ProtocolDissection {
        protocol: Protocol::Bzr,
        tokens,
        residual_payload: payload.get(pos..)?.to_vec(),
        explicit_transport: None,
    })
}
