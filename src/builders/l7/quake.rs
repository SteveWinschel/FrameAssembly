//! NetQuake Game Protocol (`quake`) wire payload builder.
//!
//! Standard: id Software NetQuake UDP Protocol (UDP 26000).

use alloc::vec::Vec;

use crate::ast::QuakeSpec;
use crate::builders::WireContext;

/// Default zero-modifier `quake` payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x80, 0x00, 0x00, 0x0c, 0x01, 0x51, 0x55, 0x41, 0x4b, 0x45, 0x00, 0x03,
];

/// Builds a `quake` wire payload from `spec` and `payload_bytes`.
pub fn build_quake_payload(
    _ctx: &WireContext<'_>,
    spec: &QuakeSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    if *spec == QuakeSpec::default() {
        let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
        body.extend_from_slice(DEFAULT_BODY);
        body.extend_from_slice(payload_bytes);
        return body;
    }

    let mut flags = spec
        .netflags
        .unwrap_or(if (spec.reliable || spec.eom) && !spec.control {
            0
        } else {
            0x8000
        });
    if spec.control {
        flags |= 0x8000;
    }
    if spec.reliable {
        flags |= 0x0001;
    }
    if spec.eom {
        flags |= 0x0010;
    }

    let mut body = Vec::new();
    if (flags & 0x8000) != 0 {
        let qcode = spec.qcode.unwrap_or(1);
        body.push(qcode);
        match qcode {
            1 => {
                body.extend_from_slice(spec.gamename.unwrap_or("QUAKE").as_bytes());
                body.push(0);
                body.push(spec.qver.unwrap_or(3));
            }
            3 => {
                body.push(spec.playeridx.unwrap_or(0));
            }
            4 => {
                body.extend_from_slice(spec.rulename.unwrap_or("").as_bytes());
                body.push(0);
            }
            _ => {}
        }
    } else {
        body.extend_from_slice(&spec.qseq.unwrap_or(0).to_be_bytes());
    }
    if let Some(ref extra) = spec.bodyhex {
        body.extend_from_slice(extra);
    }

    let total_len = (4 + body.len()) as u16;
    let mut out = Vec::with_capacity(4 + body.len() + payload_bytes.len());
    out.extend_from_slice(&flags.to_be_bytes());
    out.extend_from_slice(&total_len.to_be_bytes());
    out.extend_from_slice(&body);
    out.extend_from_slice(payload_bytes);
    out
}
