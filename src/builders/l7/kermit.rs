//! Kermit File Transfer Protocol (`kermit`) Layer 7 wire payload builder.
//!
//! Standard: RFC 2839 / Columbia Kermit Spec (<https://www.kermitproject.org/kproto.pdf>).

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::KermitSpec;
use crate::builders::WireContext;

/// Builds a `kermit` wire payload from `spec` and `payload_bytes`.
pub fn build_kermit_payload(
    _ctx: &WireContext<'_>,
    spec: &KermitSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let mark = spec.mark.unwrap_or(0x01);
    let seqno = spec.seqno.unwrap_or(0) & 0x3F;
    let pkttype = spec.pkttype.and_then(|s| s.bytes().next()).unwrap_or(b'S');
    let data = spec
        .data
        .map(|raw| crate::parser::unescape_string(raw).unwrap_or_else(|_| String::from(raw)));
    let has_s_params = data.is_none()
        && (pkttype == b'S'
            || spec.maxl.is_some()
            || spec.timeo.is_some()
            || spec.npad.is_some()
            || spec.eol.is_some());
    let default_check = if has_s_params { "-#" } else { "#" };
    let check = spec.check.unwrap_or(default_check);

    let mut body = Vec::with_capacity(16);
    if has_s_params {
        let maxl = spec.maxl.unwrap_or(94);
        let timeo = spec.timeo.unwrap_or(10);
        let npad = spec.npad.unwrap_or(0);
        let eol = spec.eol.unwrap_or(0x40);
        body.push(maxl.saturating_add(32));
        body.push(timeo.saturating_add(32));
        body.push(npad.saturating_add(32));
        body.push(eol);
    } else if let Some(ref d) = data {
        body.extend_from_slice(d.as_bytes());
    }
    body.extend_from_slice(check.as_bytes());

    let auto_len = u8::try_from(body.len()).unwrap_or(0);
    let pktlen = spec.pktlen.unwrap_or(auto_len);

    let mut out = Vec::with_capacity(5 + body.len() + payload_bytes.len());
    out.push(mark);
    out.push(pktlen);
    out.push(seqno.saturating_add(32));
    out.push(pkttype);
    out.extend_from_slice(&body);
    out.push(0x0D);
    if !payload_bytes.is_empty() {
        out.extend_from_slice(payload_bytes);
    }
    out
}
