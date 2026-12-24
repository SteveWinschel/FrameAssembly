//! Bazaar Smart Protocol (`bzr`) wire payload builder.
//!
//! Standard: Bazaar (bzr) Smart Server Protocol v3 (IANA TCP 4155).

use alloc::vec::Vec;
use core::fmt::Write as _;

use crate::ast::BzrSpec;
use crate::builders::WireContext;

/// Default zero-modifier `bzr` payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x62, 0x7a, 0x72, 0x20, 0x6d, 0x65, 0x73, 0x73, 0x61, 0x67, 0x65, 0x20, 0x33, 0x20, 0x28, 0x62,
    0x7a, 0x72, 0x20, 0x31, 0x2e, 0x36, 0x29, 0x0a, 0x00, 0x00, 0x00, 0x02, 0x64, 0x65, 0x6f, 0x00,
    0x00, 0x00, 0x01, 0x31, 0x65,
];

/// Builds a `bzr` wire payload from `spec` and `payload_bytes`.
pub fn build_bzr_payload(
    _ctx: &WireContext<'_>,
    spec: &BzrSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    if *spec == BzrSpec::default() {
        let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
        body.extend_from_slice(DEFAULT_BODY);
        body.extend_from_slice(payload_bytes);
        return body;
    }

    let isresp = spec.isresp.unwrap_or(false);
    let bzrver = spec.bzrver.unwrap_or(3);
    let default_banner = match (isresp, bzrver) {
        (true, 2) => "bzr response 2 (bzr 1.6)",
        (true, _) => "bzr response 3 (bzr 1.6)",
        (false, 2) => "bzr message 2 (bzr 1.6)",
        (false, _) => "bzr message 3 (bzr 1.6)",
    };
    let banner = spec.banner.unwrap_or(default_banner);
    let branch = spec.branch.unwrap_or("");
    let headers_owned;
    let headers = if !branch.is_empty() && spec.headers.unwrap_or("de") == "de" {
        let mut s = alloc::string::String::with_capacity(branch.len() + 16);
        let _ = write!(s, "d6:branch{}:{branch}e", branch.len());
        headers_owned = s;
        headers_owned.as_str()
    } else {
        spec.headers.unwrap_or("de")
    };
    let bodykind = spec.bodykind.unwrap_or("o");
    let arg = spec.arg.unwrap_or("1");
    let bodydata = spec.bodydata.as_deref().unwrap_or(&[]);
    let endmarker = spec.endmarker.unwrap_or(true);

    let mut out = Vec::with_capacity(
        banner.len() + headers.len() + arg.len() + bodydata.len() + 16 + payload_bytes.len(),
    );
    out.extend_from_slice(banner.as_bytes());
    out.push(b'\n');
    out.extend_from_slice(&(headers.len() as u32).to_be_bytes());
    out.extend_from_slice(headers.as_bytes());
    if bodykind == "b" {
        out.push(b'b');
        let blen = spec.bytelen.unwrap_or(bodydata.len() as u32) as usize;
        out.extend_from_slice(&(blen as u32).to_be_bytes());
        out.extend_from_slice(bodydata);
        if blen > bodydata.len() && blen <= 65536 {
            out.resize(out.len() + (blen - bodydata.len()), 0);
        }
    } else if bodykind != "e" {
        out.push(bodykind.as_bytes().first().copied().unwrap_or(b'o'));
        out.extend_from_slice(&(arg.len() as u32).to_be_bytes());
        out.extend_from_slice(arg.as_bytes());
        if !bodydata.is_empty() {
            out.push(b'b');
            out.extend_from_slice(&(bodydata.len() as u32).to_be_bytes());
            out.extend_from_slice(bodydata);
        }
    }
    if endmarker {
        out.push(b'e');
    }
    out.extend_from_slice(payload_bytes);
    out
}
