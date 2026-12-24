//! ISC BIND9 Lightweight Resolver (`lwres`) wire payload builder.
//!
//! Standard: ISC BIND9 LWRES.

use crate::ast::LwresSpec;
use crate::builders::WireContext;
use alloc::vec::Vec;

/// Builds a `lwres` wire payload from `spec` and `payload_bytes`.
pub fn build_lwres_payload(
    _ctx: &WireContext<'_>,
    spec: &LwresSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let version = spec.version.unwrap_or(0);
    let pktflags = spec.pktflags.unwrap_or(0);
    let serial = spec.serial.unwrap_or(1);
    let mut opcode = 0u32;
    if spec.noop {
        opcode = 0;
    }
    if spec.gabn {
        opcode = 0x0001_0001;
    }
    if spec.gnba {
        opcode = 0x0001_0002;
    }
    if spec.grbn {
        opcode = 0x0001_0003;
    }
    if let Some(op) = spec.opcode {
        opcode = op;
    }
    let result = spec.result.unwrap_or(0);
    let recvlen = spec.recvlen.unwrap_or(4096);
    let authtype = spec.authtype.unwrap_or(0);

    let mut body = Vec::with_capacity(32 + payload_bytes.len());
    body.extend_from_slice(&[0, 0, 0, 0]);
    body.extend_from_slice(&version.to_be_bytes());
    body.extend_from_slice(&pktflags.to_be_bytes());
    body.extend_from_slice(&serial.to_be_bytes());
    body.extend_from_slice(&opcode.to_be_bytes());
    body.extend_from_slice(&result.to_be_bytes());
    body.extend_from_slice(&recvlen.to_be_bytes());
    body.extend_from_slice(&authtype.to_be_bytes());
    body.extend_from_slice(&[0x00, 0x00]);
    if let Some(qn) = spec.queryname {
        let len = qn.len().min(usize::from(u16::MAX)) as u16;
        body.extend_from_slice(&[0x00, 0x00]);
        body.extend_from_slice(&len.to_be_bytes());
        body.extend_from_slice(&qn.as_bytes()[..usize::from(len)]);
        body.push(0);
    } else {
        body.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]);
    }
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    let plen = (body.len() - 4) as u32;
    body[0..4].copy_from_slice(&plen.to_be_bytes());
    body
}
