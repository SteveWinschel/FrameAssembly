//! libp2p multistream-select 1.0 (`libp2p`) Layer 7 wire payload builder.
//!
//! Standard: libp2p multistream-select Spec (<https://github.com/multiformats/multistream-select>).

use alloc::vec::Vec;

use crate::ast::Libp2pSpec;
use crate::builders::WireContext;

/// Appends an unsigned LEB128 varuint onto `out`.
fn push_varuint(out: &mut Vec<u8>, mut val: usize) {
    loop {
        let mut byte = (val & 0x7F) as u8;
        val >>= 7;
        if val != 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if val == 0 {
            break;
        }
    }
}

/// Builds a `libp2p` wire payload from `spec` and `payload_bytes`.
pub fn build_libp2p_payload(
    _ctx: &WireContext<'_>,
    spec: &Libp2pSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let text = if spec.ls.unwrap_or(false) {
        "ls"
    } else if spec.na.unwrap_or(false) {
        "na"
    } else {
        spec.protoid.unwrap_or("/multistream/1.0.0")
    };
    let mut out = Vec::with_capacity(text.len() + 4 + payload_bytes.len());
    push_varuint(&mut out, text.len().saturating_add(1));
    out.extend_from_slice(text.as_bytes());
    out.push(b'\n');
    if !payload_bytes.is_empty() {
        out.extend_from_slice(payload_bytes);
    }
    out
}
