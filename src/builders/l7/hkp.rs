//! OpenPGP HTTP Keyserver Protocol (HKP) (`hkp`) Layer 7 wire payload builder.
//!
//! Standard: draft-shaw-openpgp-hkp-00 (<https://datatracker.ietf.org/doc/html/draft-shaw-openpgp-hkp-00>).

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;

use crate::ast::HkpSpec;
use crate::builders::WireContext;

/// Builds an `hkp` wire payload from `spec` and `payload_bytes`.
pub fn build_hkp_payload(
    _ctx: &WireContext<'_>,
    spec: &HkpSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let status = spec.status.unwrap_or(0);
    let keytext = match spec.keytext {
        Some(raw) => crate::parser::unescape_string(raw).unwrap_or_else(|_| String::from(raw)),
        None => String::new(),
    };
    let mut head = String::new();
    if status != 0 {
        let _ = write!(
            head,
            "HTTP/1.1 {status} OK\r\nContent-Type: application/pgp-keys\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            keytext.len()
        );
    } else {
        let method = spec.method.unwrap_or("GET");
        let op = spec.op.unwrap_or("get");
        let host = spec.hosthdr.unwrap_or("keys.example.test");
        if method == "POST" || op == "add" {
            let _ = write!(
                head,
                "POST /pks/add HTTP/1.1\r\nHost: {host}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                keytext.len()
            );
        } else {
            let search = spec.search.unwrap_or("0x0123456789ABCDEF");
            let mut uri = alloc::format!("/pks/lookup?op={op}&search={search}");
            if let Some(opts) = spec.options
                && !opts.is_empty()
            {
                let _ = write!(uri, "&options={opts}");
            }
            if spec.fingerprint.unwrap_or(false) {
                uri.push_str("&fingerprint=on");
            }
            let _ = write!(
                head,
                "{method} {uri} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n"
            );
        }
    }
    let mut out = Vec::with_capacity(head.len() + keytext.len() + payload_bytes.len());
    out.extend_from_slice(head.as_bytes());
    out.extend_from_slice(keytext.as_bytes());
    if !payload_bytes.is_empty() {
        out.extend_from_slice(payload_bytes);
    }
    out
}
