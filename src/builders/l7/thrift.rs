//! Apache Thrift Binary Protocol (`thrift`) wire payload builder.
//!
//! Standard: Apache Thrift Binary/Strict Protocol Specification (default TCP 9090).

use alloc::vec::Vec;

use crate::ast::ThriftSpec;
use crate::builders::WireContext;

/// Default zero-modifier `thrift` payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x80, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x04, 0x70, 0x69, 0x6e, 0x67, 0x00, 0x00, 0x00, 0x01,
    0x00,
];

/// Builds a `thrift` wire payload from `spec` and `payload_bytes`.
pub fn build_thrift_payload(
    _ctx: &WireContext<'_>,
    spec: &ThriftSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    if *spec == ThriftSpec::default() {
        let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
        body.extend_from_slice(DEFAULT_BODY);
        body.extend_from_slice(payload_bytes);
        return body;
    }

    let tmsgtype = if spec.reply {
        2
    } else if spec.exception {
        3
    } else if spec.oneway {
        4
    } else if spec.call {
        1
    } else {
        spec.tmsgtype.unwrap_or(1)
    };
    let tver = spec.tversion.unwrap_or(0x8001);
    let method = spec.methodname.unwrap_or("ping").as_bytes();
    let seqid = spec.tseqid.unwrap_or(1);

    let mut inner = Vec::with_capacity(17 + method.len());
    inner.extend_from_slice(&tver.to_be_bytes());
    inner.push(0);
    inner.push(tmsgtype);
    inner.extend_from_slice(&(method.len() as u32).to_be_bytes());
    inner.extend_from_slice(method);
    inner.extend_from_slice(&seqid.to_be_bytes());

    let ftype = spec.fieldtype.unwrap_or(if spec.fieldstr.is_some() {
        11
    } else if spec.fieldi32.is_some() {
        8
    } else {
        0
    });
    if ftype != 0 {
        inner.push(ftype);
        inner.extend_from_slice(&spec.fieldid.unwrap_or(1).to_be_bytes());
        match ftype {
            2 => inner.push(u8::from(spec.fieldi32.unwrap_or(0) != 0)),
            8 => inner.extend_from_slice(&spec.fieldi32.unwrap_or(0).to_be_bytes()),
            10 => inner.extend_from_slice(&i64::from(spec.fieldi32.unwrap_or(0)).to_be_bytes()),
            11 => {
                let s = spec.fieldstr.unwrap_or("").as_bytes();
                inner.extend_from_slice(&(s.len() as u32).to_be_bytes());
                inner.extend_from_slice(s);
            }
            _ => {}
        }
    }
    inner.push(0);

    let mut out = Vec::with_capacity(4 + inner.len() + payload_bytes.len());
    if spec.framed {
        out.extend_from_slice(&(inner.len() as u32).to_be_bytes());
    }
    out.extend_from_slice(&inner);
    out.extend_from_slice(payload_bytes);
    out
}
