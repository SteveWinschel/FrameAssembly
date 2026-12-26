//! Apache Solr HTTP Query/Update API (`solr`) reverse decompiler.
//!
//! Standard: Apache Solr Reference Guide (<https://solr.apache.org/guide/solr/latest/query-guide/common-query-parameters.html>).

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;

use crate::ast::Protocol;
use crate::reverse::{ProtocolDissection, push_if, push_str_if};

/// Attempts to dissect a `solr` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_solr(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload == crate::builders::l7::solr::DEFAULT_BODY {
        return Some(ProtocolDissection {
            protocol: Protocol::Solr,
            tokens: String::from("solr"),
            residual_payload: Vec::new(),
            explicit_transport: None,
        });
    }
    let sep = payload.windows(4).position(|w| w == b"\r\n\r\n")?;
    let head = core::str::from_utf8(payload.get(..sep)?).ok()?;
    let residual = payload.get(sep.checked_add(4)?..)?.to_vec();
    let mut lines = head.split("\r\n");
    let start_line = lines.next()?;
    let mut hosthdr = "";
    let mut is_solr_server = false;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let val = v.trim();
            if k.eq_ignore_ascii_case("host") {
                hosthdr = val;
            } else if k.eq_ignore_ascii_case("server") && val.eq_ignore_ascii_case("Apache-Solr") {
                is_solr_server = true;
            }
        }
    }

    let mut tokens = String::from("solr");
    if let Some(rest) = start_line.strip_prefix("HTTP/1.1 ") {
        if !is_solr_server {
            return None;
        }
        let status: u16 = rest.split_whitespace().next()?.parse().ok()?;
        push_if(&mut tokens, "status", status, 0);
    } else {
        let mut parts = start_line.split_whitespace();
        let method = parts.next()?;
        let uri = parts.next()?;
        let ver = parts.next()?;
        if !ver.starts_with("HTTP/1.") {
            return None;
        }
        let after_solr = uri.strip_prefix("/solr/")?;
        let (path_part, query_part) = match after_solr.split_once('?') {
            Some((p, q)) => (p, q),
            None => (after_solr, ""),
        };
        let (core, handler) = path_part.split_once('/')?;
        let mut query = "";
        let mut wt = "";
        let mut rows: Option<u32> = None;
        let mut start: Option<u32> = None;
        for pair in query_part.split('&') {
            if let Some(v) = pair.strip_prefix("q=") {
                query = v;
            } else if let Some(v) = pair.strip_prefix("wt=") {
                wt = v;
            } else if let Some(v) = pair.strip_prefix("rows=") {
                rows = v.parse().ok();
            } else if let Some(v) = pair.strip_prefix("start=") {
                start = v.parse().ok();
            }
        }
        push_str_if(&mut tokens, "method", method, "GET");
        push_str_if(&mut tokens, "core", core, "gettingstarted");
        push_str_if(&mut tokens, "handler", handler, "select");
        push_str_if(&mut tokens, "query", query, "*:*");
        if let Some(r) = rows {
            let _ = write!(tokens, " rows {r}");
        }
        if let Some(s) = start {
            let _ = write!(tokens, " start {s}");
        }
        push_str_if(&mut tokens, "wt", wt, "json");
        push_str_if(&mut tokens, "hosthdr", hosthdr, "solr.example.test:8983");
    }

    Some(ProtocolDissection {
        protocol: Protocol::Solr,
        tokens,
        residual_payload: residual,
        explicit_transport: None,
    })
}
