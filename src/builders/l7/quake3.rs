//! Quake III Arena Game Protocol (`quake3`) wire payload builder.
//!
//! Standard: id Software Quake III Arena UDP Protocol (UDP 27960 / 27950).

use alloc::vec::Vec;
use core::fmt::Write as _;

use crate::ast::Quake3Spec;
use crate::builders::WireContext;

/// Default zero-modifier `quake3` payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0xff, 0xff, 0xff, 0xff, 0x02, 0x67, 0x65, 0x74, 0x73, 0x74, 0x61, 0x74, 0x75, 0x73, 0x0a, 0x00,
];

/// Builds a `quake3` wire payload from `spec` and `payload_bytes`.
pub fn build_quake3_payload(
    _ctx: &WireContext<'_>,
    spec: &Quake3Spec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    if *spec == Quake3Spec::default() {
        let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
        body.extend_from_slice(DEFAULT_BODY);
        body.extend_from_slice(payload_bytes);
        return body;
    }

    let is_connless = spec.connectionless
        || (spec.qseq.is_none()
            && !spec.qrel
            && spec.qack.is_none()
            && !spec.qackrel
            && spec.qport.is_none());

    let extra = spec.bodyhex.as_deref().unwrap_or(&[]);
    let mut out = Vec::with_capacity(32 + extra.len() + payload_bytes.len());
    if is_connless {
        out.extend_from_slice(&[0xff, 0xff, 0xff, 0xff]);
        let marker = spec.q3marker.unwrap_or(2);
        if marker != 0 {
            out.push(marker);
        }
        let mut line = alloc::string::String::from(spec.cmdtext.unwrap_or("getstatus"));
        if let Some(ui) = spec.userinfo
            && !ui.is_empty()
        {
            let _ = write!(line, " {ui}");
        }
        out.extend_from_slice(line.as_bytes());
        out.push(b'\n');
        out.push(0);
    } else {
        let seq = (u32::from(spec.qrel) << 31) | (spec.qseq.unwrap_or(1) & 0x7fff_ffff);
        let ack = (u32::from(spec.qackrel) << 31) | (spec.qack.unwrap_or(0) & 0x7fff_ffff);
        out.extend_from_slice(&seq.to_le_bytes());
        out.extend_from_slice(&ack.to_le_bytes());
        out.extend_from_slice(&spec.qport.unwrap_or(12_345).to_le_bytes());
    }
    out.extend_from_slice(extra);
    out.extend_from_slice(payload_bytes);
    out
}
