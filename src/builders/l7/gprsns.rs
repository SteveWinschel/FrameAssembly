//! GPRS Network Service (`gprsns`) wire payload builder.
//!
//! Standard: 3GPP TS 48.016.

use crate::ast::GprsnsSpec;
use crate::builders::WireContext;
use alloc::vec::Vec;

/// Builds a `gprsns` wire payload from `spec` and `payload_bytes`.
pub fn build_gprsns_payload(
    _ctx: &WireContext<'_>,
    spec: &GprsnsSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let mut pdutype = 0x00u8;
    if spec.unitdata {
        pdutype = 0x00;
    }
    if spec.nsreset {
        pdutype = 0x02;
    }
    if spec.nsresetack {
        pdutype = 0x03;
    }
    if spec.nsblock {
        pdutype = 0x04;
    }
    if spec.nsblockack {
        pdutype = 0x05;
    }
    if spec.nsunblock {
        pdutype = 0x06;
    }
    if spec.nsunblockack {
        pdutype = 0x07;
    }
    if spec.nsstatus {
        pdutype = 0x08;
    }
    if spec.nsalive {
        pdutype = 0x0A;
    }
    if spec.nsaliveack {
        pdutype = 0x0B;
    }
    if let Some(p) = spec.pdutype {
        pdutype = p;
    }
    let sductrl = spec.sductrl.unwrap_or(0);
    let bvci = spec.bvci.unwrap_or(2);
    let cause = spec.cause.unwrap_or(5);

    let mut body = Vec::with_capacity(16 + payload_bytes.len());
    body.push(pdutype);
    if pdutype == 0x00 {
        body.push(sductrl);
        body.extend_from_slice(&bvci.to_be_bytes());
        body.extend_from_slice(&[0x22, 0x04, 0x82]);
        body.extend_from_slice(&bvci.to_be_bytes());
        body.extend_from_slice(&[0x07, 0x81, cause]);
        if let Some(nsei) = spec.nsei {
            body.extend_from_slice(&[0x04, 0x82]);
            body.extend_from_slice(&nsei.to_be_bytes());
        }
    } else {
        if let Some(c) = spec.cause {
            body.extend_from_slice(&[0x00, 0x81, c]);
        }
        if let Some(nsei) = spec.nsei {
            body.extend_from_slice(&[0x04, 0x82]);
            body.extend_from_slice(&nsei.to_be_bytes());
        }
        if let Some(b) = spec.bvci {
            body.extend_from_slice(&[0x01, 0x82]);
            body.extend_from_slice(&b.to_be_bytes());
        }
    }
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    body
}
