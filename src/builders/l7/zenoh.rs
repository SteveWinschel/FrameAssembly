//! Eclipse Zenoh v1 Wire Protocol (`zenoh`) Layer 7 wire payload builder.
//!
//! Standard: Eclipse Zenoh Protocol Specification (<https://zenoh.io/docs/manual/protocol/>).

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::ZenohSpec;
use crate::builders::WireContext;

/// Default zero-modifier `zenoh` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[0x24, 0x01, 0x00, 0x05, 0x68, 0x65, 0x6C, 0x6C, 0x6F];

/// Unescapes a `.frasm` string modifier value.
fn dec(raw: &str) -> String {
    crate::parser::unescape_string(raw).unwrap_or_else(|_| String::from(raw))
}

/// Appends an unsigned LEB128 variable-length integer (Zenoh VLE).
fn push_vle(out: &mut Vec<u8>, mut v: u64) {
    loop {
        let mut b = (v & 0x7F) as u8;
        v >>= 7;
        if v != 0 {
            b |= 0x80;
        }
        out.push(b);
        if v == 0 {
            break;
        }
    }
}

/// Builds a `zenoh` wire payload from `spec` and `payload_bytes`.
pub fn build_zenoh_payload(
    _ctx: &WireContext<'_>,
    spec: &ZenohSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    if *spec == ZenohSpec::default() {
        let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
        body.extend_from_slice(DEFAULT_BODY);
        body.extend_from_slice(payload_bytes);
        return body;
    }

    let is_session = spec.whatami.is_some() || spec.zid.is_some();
    let msgid = spec.msgid.unwrap_or(if is_session { 1 } else { 4 }) & 0x1F;
    let has_expr = spec.exprid.is_some() || spec.keyexpr.is_some();
    let default_flags = if matches!(msgid, 0 | 1 | 3) {
        0
    } else if has_expr {
        3
    } else {
        1
    };
    let flags = spec.flags.unwrap_or(default_flags) & 0x07;

    let mut out = Vec::with_capacity(32 + payload_bytes.len());
    out.push((flags << 5) | msgid);
    if matches!(msgid, 0 | 1 | 3) {
        out.push(spec.whatami.unwrap_or(2));
        let zid = spec.zid.as_deref().unwrap_or(&[]);
        push_vle(&mut out, zid.len() as u64);
        out.extend_from_slice(zid);
    } else {
        push_vle(&mut out, u64::from(spec.seqnum.unwrap_or(1)));
        out.push(spec.encoding.unwrap_or(0));
        if (flags & 0x02) != 0 || has_expr {
            push_vle(&mut out, u64::from(spec.exprid.unwrap_or(0)));
            let ke = spec.keyexpr.map(dec).unwrap_or_default();
            push_vle(&mut out, ke.len() as u64);
            out.extend_from_slice(ke.as_bytes());
        }
        let body = spec.payloaddata.as_deref().unwrap_or(b"hello");
        push_vle(&mut out, body.len() as u64);
        out.extend_from_slice(body);
    }
    out.extend_from_slice(payload_bytes);
    out
}
