//! Apache Solr HTTP Query/Update API (`solr`) Layer 7 wire payload builder.
//!
//! Standard: Apache Solr Reference Guide (<https://solr.apache.org/guide/solr/latest/query-guide/common-query-parameters.html>).

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;

use crate::ast::SolrSpec;
use crate::builders::WireContext;

/// Default zero-modifier `solr` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x47, 0x45, 0x54, 0x20, 0x2F, 0x73, 0x6F, 0x6C, 0x72, 0x2F, 0x67, 0x65, 0x74, 0x74, 0x69, 0x6E,
    0x67, 0x73, 0x74, 0x61, 0x72, 0x74, 0x65, 0x64, 0x2F, 0x73, 0x65, 0x6C, 0x65, 0x63, 0x74, 0x3F,
    0x71, 0x3D, 0x2A, 0x3A, 0x2A, 0x26, 0x77, 0x74, 0x3D, 0x6A, 0x73, 0x6F, 0x6E, 0x20, 0x48, 0x54,
    0x54, 0x50, 0x2F, 0x31, 0x2E, 0x31, 0x0D, 0x0A, 0x48, 0x6F, 0x73, 0x74, 0x3A, 0x20, 0x73, 0x6F,
    0x6C, 0x72, 0x2E, 0x65, 0x78, 0x61, 0x6D, 0x70, 0x6C, 0x65, 0x2E, 0x74, 0x65, 0x73, 0x74, 0x3A,
    0x38, 0x39, 0x38, 0x33, 0x0D, 0x0A, 0x43, 0x6F, 0x6E, 0x6E, 0x65, 0x63, 0x74, 0x69, 0x6F, 0x6E,
    0x3A, 0x20, 0x63, 0x6C, 0x6F, 0x73, 0x65, 0x0D, 0x0A, 0x0D, 0x0A,
];

/// Unescapes a `.frasm` string modifier value.
fn dec(raw: &str) -> String {
    crate::parser::unescape_string(raw).unwrap_or_else(|_| String::from(raw))
}

/// Maps an HTTP status code to its standard reason phrase.
fn reason_phrase(status: u16) -> &'static str {
    match status {
        200 => "OK",
        400 => "Bad Request",
        404 => "Not Found",
        500 => "Internal Server Error",
        _ => "OK",
    }
}

/// Builds a `solr` wire payload from `spec` and `payload_bytes`.
pub fn build_solr_payload(
    _ctx: &WireContext<'_>,
    spec: &SolrSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    if *spec == SolrSpec::default() {
        let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
        body.extend_from_slice(DEFAULT_BODY);
        body.extend_from_slice(payload_bytes);
        return body;
    }

    let mut http = String::with_capacity(128);
    if let Some(status) = spec.status {
        let _ = write!(
            http,
            "HTTP/1.1 {status} {}\r\nServer: Apache-Solr\r\nContent-Type: application/json\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            reason_phrase(status)
        );
    } else {
        let method = spec.method.map(dec).unwrap_or_else(|| String::from("GET"));
        let core = spec
            .core
            .map(dec)
            .unwrap_or_else(|| String::from("gettingstarted"));
        let handler = spec
            .handler
            .map(dec)
            .unwrap_or_else(|| String::from("select"));
        let query = spec.query.map(dec).unwrap_or_else(|| String::from("*:*"));
        let wt = spec.wt.map(dec).unwrap_or_else(|| String::from("json"));
        let hosthdr = spec
            .hosthdr
            .map(dec)
            .unwrap_or_else(|| String::from("solr.example.test:8983"));
        let _ = write!(http, "{method} /solr/{core}/{handler}?q={query}&wt={wt}");
        if let Some(rows) = spec.rows {
            let _ = write!(http, "&rows={rows}");
        }
        if let Some(start) = spec.start {
            let _ = write!(http, "&start={start}");
        }
        let _ = write!(
            http,
            " HTTP/1.1\r\nHost: {hosthdr}\r\nConnection: close\r\n\r\n"
        );
    }

    let mut out = Vec::with_capacity(http.len() + payload_bytes.len());
    out.extend_from_slice(http.as_bytes());
    out.extend_from_slice(payload_bytes);
    out
}
