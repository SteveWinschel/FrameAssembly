//! BSD Remote Who Protocol (`who`) wire payload builder.
//!
//! Standard: BSD `rwhod` Protocol (UDP 513).

use alloc::vec::Vec;

use crate::ast::WhoSpec;
use crate::builders::WireContext;

/// Default zero-modifier `who` payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x01, 0x01, 0x00, 0x00, 0x65, 0x53, 0xf1, 0x00, 0x65, 0x53, 0xf1, 0x00, 0x68, 0x6f, 0x73, 0x74,
    0x31, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x65, 0x53, 0xf0, 0xff,
];

/// Copies `s` into a fixed-size NUL-padded buffer.
fn copy_fixed<const N: usize>(s: &str) -> [u8; N] {
    let mut buf = [0u8; N];
    let bytes = s.as_bytes();
    let len = bytes.len().min(N);
    buf[..len].copy_from_slice(&bytes[..len]);
    buf
}

/// Builds a `who` wire payload from `spec` and `payload_bytes`.
pub fn build_who_payload(
    _ctx: &WireContext<'_>,
    spec: &WhoSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    if *spec == WhoSpec::default() {
        let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
        body.extend_from_slice(DEFAULT_BODY);
        body.extend_from_slice(payload_bytes);
        return body;
    }

    let has_ent = spec.ttyline.is_some() || spec.username.is_some() || spec.idle.is_some();
    let mut out = Vec::with_capacity(60 + if has_ent { 24 } else { 0 } + payload_bytes.len());
    out.push(spec.whover.unwrap_or(1));
    out.push(spec.whotype.unwrap_or(1));
    out.extend_from_slice(&[0, 0]);
    out.extend_from_slice(&spec.sendtime.unwrap_or(1_700_000_000).to_be_bytes());
    out.extend_from_slice(&spec.recvtime.unwrap_or(1_700_000_000).to_be_bytes());
    out.extend_from_slice(&copy_fixed::<32>(spec.hostname.unwrap_or("host1")));
    out.extend_from_slice(&spec.load1.unwrap_or(0).to_be_bytes());
    out.extend_from_slice(&spec.load5.unwrap_or(0).to_be_bytes());
    out.extend_from_slice(&spec.load15.unwrap_or(0).to_be_bytes());
    out.extend_from_slice(&spec.boottime.unwrap_or(1_699_999_999).to_be_bytes());

    if has_ent {
        out.extend_from_slice(&copy_fixed::<8>(spec.ttyline.unwrap_or("")));
        out.extend_from_slice(&copy_fixed::<8>(spec.username.unwrap_or("")));
        out.extend_from_slice(&0u32.to_be_bytes());
        out.extend_from_slice(&spec.idle.unwrap_or(0).to_be_bytes());
    }

    out.extend_from_slice(payload_bytes);
    out
}
