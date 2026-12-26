//! InfluxDB Line Protocol (HTTP/UDP) (`influxline`) reverse decompiler.
//!
//! Standard: InfluxDB v2/v3 Line Protocol (<https://docs.influxdata.com/influxdb/v2/reference/syntax/line-protocol/>).

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::Protocol;
use crate::reverse::l7::{find_subslice, split_crlf_headers};
use crate::reverse::{ProtocolDissection, push_if, push_str_if, sd};

/// Attempts to dissect an `influxline` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_influxline(payload: &[u8]) -> Option<ProtocolDissection> {
    find_subslice(payload, b"/api/v2/write")?;
    let (hdrs, body) = split_crlf_headers(payload)?;
    let mut lines = hdrs.split("\r\n");
    let start_line = lines.next()?;
    if !start_line.starts_with("HTTP/1.") {
        let mut parts = start_line.split(' ');
        let method = parts.next()?;
        let _uri = parts.next()?;
        let ver = parts.next()?;
        if method.is_empty()
            || !method
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
            || !ver.starts_with("HTTP/1.")
        {
            return None;
        }
    }
    let mut hosthdr = "";
    let mut content_len: Option<usize> = None;
    for line in lines {
        if let Some(v) = line.strip_prefix("Host: ") {
            hosthdr = v.trim();
        } else if let Some(v) = line.strip_prefix("Content-Length: ") {
            content_len = v.trim().parse::<usize>().ok();
        }
    }
    let mut t = String::from("influxline");
    if let Some(rest) = start_line.strip_prefix("HTTP/1.1 ") {
        let code = rest.split(' ').next()?.parse::<u16>().ok()?;
        push_if(&mut t, "status", code, 0);
        return Some(sd(Protocol::Influxline, t, body.to_vec()));
    }
    let mut parts = start_line.split(' ');
    let method = parts.next()?;
    let uri = parts.next()?;
    push_str_if(&mut t, "method", method, "POST");
    if let Some(query) = uri.strip_prefix("/api/v2/write?") {
        for kv in query.split('&') {
            if let Some(v) = kv.strip_prefix("org=") {
                push_str_if(&mut t, "org", v, "acme");
            } else if let Some(v) = kv.strip_prefix("bucket=") {
                push_str_if(&mut t, "bucket", v, "metrics");
            } else if let Some(v) = kv.strip_prefix("precision=") {
                push_str_if(&mut t, "precision", v, "s");
            }
        }
    }
    push_str_if(&mut t, "hosthdr", hosthdr, "influx.example.test:8086");
    let used = content_len.unwrap_or(body.len()).min(body.len());
    let line = core::str::from_utf8(body.get(..used)?)
        .ok()?
        .trim_end_matches('\n');
    let cols: Vec<&str> = line.split(' ').collect();
    if cols.len() == 3 {
        if let Some((meas, tags)) = cols[0].split_once(',') {
            push_str_if(&mut t, "measurement", meas, "cpu");
            push_str_if(&mut t, "tags", tags, "host=srv1");
        } else {
            push_str_if(&mut t, "measurement", cols[0], "cpu");
            push_str_if(&mut t, "tags", "", "host=srv1");
        }
        push_str_if(&mut t, "fields", cols[1], "usage=42.5");
        push_if(
            &mut t,
            "timestamp",
            cols[2].parse::<u64>().ok()?,
            1_700_000_000,
        );
    }
    Some(sd(
        Protocol::Influxline,
        t,
        body.get(used..).unwrap_or(&[]).to_vec(),
    ))
}
