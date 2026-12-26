//! Transport Adapter Layer Interface (RFC 3094) (`tali`) Layer 7 wire payload builder.
//!
//! Standard: RFC 3094 (Tekelec's Transport Adapter Layer Interface).

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::TaliSpec;
use crate::builders::WireContext;

/// Default zero-modifier `tali` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] =
    &[0x54, 0x41, 0x4C, 0x49, 0x74, 0x65, 0x73, 0x74, 0x00, 0x00];

/// Unescapes a `.frasm` string modifier value.
fn dec(raw: &str) -> String {
    crate::parser::unescape_string(raw).unwrap_or_else(|_| String::from(raw))
}

/// Copies up to 4 bytes of `text`, NUL-padding shorter values.
fn fixed4(text: &str) -> [u8; 4] {
    let mut buf = [0u8; 4];
    let b = text.as_bytes();
    let n = b.len().min(4);
    buf[..n].copy_from_slice(&b[..n]);
    buf
}

/// Builds a `tali` wire payload from `spec` and `payload_bytes`.
pub fn build_tali_payload(
    _ctx: &WireContext<'_>,
    spec: &TaliSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    if *spec == TaliSpec::default() {
        let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
        body.extend_from_slice(DEFAULT_BODY);
        body.extend_from_slice(payload_bytes);
        return body;
    }

    let sync = spec.sync.map(dec).unwrap_or_else(|| String::from("TALI"));
    let opcode = spec.opcode.map(dec).unwrap_or_else(|| String::from("test"));
    let data = spec.data.as_deref().unwrap_or(&[]);
    let msulen = spec
        .msulen
        .unwrap_or_else(|| u16::try_from(data.len()).unwrap_or(u16::MAX));

    let mut out = Vec::with_capacity(10 + data.len() + payload_bytes.len());
    out.extend_from_slice(&fixed4(&sync));
    out.extend_from_slice(&fixed4(&opcode));
    out.extend_from_slice(&msulen.to_le_bytes());
    out.extend_from_slice(data);
    out.extend_from_slice(payload_bytes);
    out
}
