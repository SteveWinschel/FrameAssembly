//! ROS 1 TCPROS Transport Protocol (`tcpros`) Layer 7 wire payload builder.
//!
//! Standard: ROS 1 TCPROS Specification (wiki.ros.org/ROS/TCPROS).

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::TcprosSpec;
use crate::builders::WireContext;

/// Default zero-modifier `tcpros` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x0C, 0x00, 0x00, 0x00, 0x08, 0x00, 0x00, 0x00, 0x74, 0x6F, 0x70, 0x69, 0x63, 0x3D, 0x2F, 0x61,
];

/// Unescapes a `.frasm` string modifier value.
fn dec(raw: &str) -> String {
    crate::parser::unescape_string(raw).unwrap_or_else(|_| String::from(raw))
}

/// Builds a `tcpros` wire payload from `spec` and `payload_bytes`.
pub fn build_tcpros_payload(
    _ctx: &WireContext<'_>,
    spec: &TcprosSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    if *spec == TcprosSpec::default() {
        let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
        body.extend_from_slice(DEFAULT_BODY);
        body.extend_from_slice(payload_bytes);
        return body;
    }

    let field = spec
        .field
        .map(dec)
        .unwrap_or_else(|| String::from("topic=/a"));
    let fb = field.as_bytes();
    let data = spec.data.as_deref().unwrap_or(&[]);
    let fieldlen = spec
        .fieldlen
        .unwrap_or_else(|| u32::try_from(fb.len()).unwrap_or(u32::MAX));
    let headerlen = spec.headerlen.unwrap_or_else(|| {
        u32::try_from(4usize.saturating_add(fb.len()).saturating_add(data.len()))
            .unwrap_or(u32::MAX)
    });

    let mut out = Vec::with_capacity(8 + fb.len() + data.len() + payload_bytes.len());
    out.extend_from_slice(&headerlen.to_le_bytes());
    out.extend_from_slice(&fieldlen.to_le_bytes());
    out.extend_from_slice(fb);
    out.extend_from_slice(data);
    out.extend_from_slice(payload_bytes);
    out
}
