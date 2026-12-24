//! D-STAR DSVT Voice/Data Stream (`dstar`) Layer 7 wire payload builder.
//!
//! Standard: DExtra / DSVT Amateur Radio Spec (<https://www.dstarinfo.com/>).

use alloc::vec::Vec;

use crate::ast::DstarSpec;
use crate::builders::WireContext;

/// Copies a space-padded fixed-width ASCII callsign into `out`.
fn push_padded<const N: usize>(out: &mut Vec<u8>, s: &str) {
    let mut buf = [b' '; N];
    let b = s.as_bytes();
    let n = b.len().min(N);
    buf[..n].copy_from_slice(&b[..n]);
    out.extend_from_slice(&buf);
}

/// Builds a `dstar` wire payload from `spec` and `payload_bytes`.
pub fn build_dstar_payload(
    _ctx: &WireContext<'_>,
    spec: &DstarSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let mut magic = *b"DSVT";
    let mb = spec.magic.unwrap_or("DSVT").as_bytes();
    if mb.len() == 4 {
        magic.copy_from_slice(mb);
    }
    let config = spec.config.unwrap_or(0x10);
    let streamid = spec.streamid.unwrap_or(0x1234);
    let pktid = spec.pktid.unwrap_or(if config == 0x20 { 0 } else { 0x80 });

    let mut out = Vec::with_capacity(56 + payload_bytes.len());
    out.extend_from_slice(&magic);
    out.push(config);
    out.extend_from_slice(&[0x00, 0x00, 0x00, 0x20, 0x00, 0x01, 0x02]);
    out.extend_from_slice(&streamid.to_be_bytes());
    out.push(pktid);
    if config == 0x20 {
        out.extend_from_slice(&[0u8; 12]);
    } else {
        out.extend_from_slice(&[0x00, 0x00, 0x00]);
        push_padded::<8>(&mut out, spec.rptr2.unwrap_or("REF001CL"));
        push_padded::<8>(&mut out, spec.rptr1.unwrap_or("REF001 G"));
        push_padded::<8>(&mut out, spec.yourcall.unwrap_or("CQCQCQ  "));
        push_padded::<8>(&mut out, spec.mycall.unwrap_or("N0CALL  "));
        push_padded::<4>(&mut out, spec.suffix.unwrap_or("DSTR"));
        out.extend_from_slice(&[0x00, 0x00]);
    }
    if !payload_bytes.is_empty() {
        out.extend_from_slice(payload_bytes);
    }
    out
}
