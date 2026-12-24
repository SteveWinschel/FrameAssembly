//! Internet Printing Protocol (IPP v2.0) (`ipp`) reverse decompiler.
//!
//! Standard: RFC 8010 / RFC 8011 (IPP over HTTP, IANA TCP 631).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, c_be_u32};
use crate::reverse::{ProtocolDissection, push_if, push_str_if};

/// Attempts to dissect an `ipp` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_ipp(payload: &[u8]) -> Option<ProtocolDissection> {
    let sep = payload.windows(4).position(|w| w == b"\r\n\r\n")?;
    let hdr_str = core::str::from_utf8(payload.get(..sep)?).ok()?;
    let mut lines = hdr_str.split("\r\n");
    let req_line = lines.next()?;
    let path = req_line.strip_prefix("POST ")?.strip_suffix(" HTTP/1.1")?;
    let mut targethost = "";
    let mut is_ipp = false;
    let mut content_len: Option<usize> = None;
    for line in lines {
        if let Some(h) = line.strip_prefix("Host: ") {
            targethost = h;
        } else if line.eq_ignore_ascii_case("Content-Type: application/ipp") {
            is_ipp = true;
        } else if let Some(len_s) = line.strip_prefix("Content-Length: ") {
            content_len = len_s.trim().parse::<usize>().ok();
        }
    }
    if !is_ipp {
        return None;
    }

    let body_start = sep.checked_add(4)?;
    let ipp_len = content_len?;
    let body_end = body_start.checked_add(ipp_len)?;
    let ipp = payload.get(body_start..body_end)?;
    if ipp.len() < 10 || ipp.get(8) != Some(&0x01) {
        return None;
    }
    let ippmajor = *ipp.first()?;
    let ippminor = *ipp.get(1)?;
    let opid = c_be_u16(ipp, 2)?;
    let reqid = c_be_u32(ipp, 4)?;

    let mut charset = "utf-8";
    let mut lang = "en";
    let mut printeruri = "";
    let mut username = "";
    let mut jobname = "";
    let mut docformat = "";

    let mut pos = 9usize;
    let mut saw_end = false;
    let mut steps = 0usize;
    while pos < ipp.len() && steps < 64 {
        steps += 1;
        let tag = *ipp.get(pos)?;
        pos += 1;
        if tag == 0x03 {
            saw_end = true;
            break;
        }
        let nlen = usize::from(c_be_u16(ipp, pos)?);
        let nstart = pos.checked_add(2)?;
        let nend = nstart.checked_add(nlen)?;
        let name = core::str::from_utf8(ipp.get(nstart..nend)?).ok()?;
        let vlen = usize::from(c_be_u16(ipp, nend)?);
        let vstart = nend.checked_add(2)?;
        let vend = vstart.checked_add(vlen)?;
        let val = core::str::from_utf8(ipp.get(vstart..vend)?).ok()?;
        match name {
            "attributes-charset" => charset = val,
            "attributes-natural-language" => lang = val,
            "printer-uri" => printeruri = val,
            "requesting-user-name" => username = val,
            "job-name" => jobname = val,
            "document-format" => docformat = val,
            _ => {}
        }
        pos = vend;
    }
    if !saw_end {
        return None;
    }

    let mut tokens = String::from("ipp");
    push_if(&mut tokens, "ippmajor", ippmajor, 2);
    push_if(&mut tokens, "ippminor", ippminor, 0);
    push_if(&mut tokens, "opid", opid, 11);
    push_if(&mut tokens, "reqid", reqid, 1);
    push_str_if(&mut tokens, "charset", charset, "utf-8");
    push_str_if(&mut tokens, "lang", lang, "en");
    push_str_if(
        &mut tokens,
        "printeruri",
        printeruri,
        "ipp://10.0.0.2:631/ipp/print",
    );
    push_str_if(&mut tokens, "jobname", jobname, "");
    push_str_if(&mut tokens, "username", username, "");
    push_str_if(&mut tokens, "path", path, "/ipp/print");
    push_str_if(&mut tokens, "targethost", targethost, "10.0.0.2:631");
    push_str_if(&mut tokens, "docformat", docformat, "");

    Some(ProtocolDissection {
        protocol: Protocol::Ipp,
        tokens,
        residual_payload: payload.get(body_end..)?.to_vec(),
        explicit_transport: None,
    })
}
