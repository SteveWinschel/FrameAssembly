//! GSM Radiotap UDP Encapsulation (`gsmtap`) wire payload builder.
//!
//! Standard: Osmocom GSMTAP v2.

use crate::ast::GsmtapSpec;
use crate::builders::WireContext;
use alloc::vec::Vec;

/// Builds a `gsmtap` wire payload from `spec` and `payload_bytes`.
pub fn build_gsmtap_payload(
    _ctx: &WireContext<'_>,
    spec: &GsmtapSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let version = spec.version.unwrap_or(2);
    let hdrlen = spec.hdrlen.unwrap_or(4).max(4);
    let taptype = spec.taptype.unwrap_or(1);
    let timeslot = spec.timeslot.unwrap_or(0);
    let mut arfcn = spec.arfcn.unwrap_or(1);
    if spec.uplink {
        arfcn |= 0x4000;
    }
    let signaldbm = spec.signaldbm.unwrap_or(-70) as u8;
    let snr = spec.snr.unwrap_or(20) as u8;
    let framenum = spec.framenum.unwrap_or(100);
    let subtype = spec.subtype.unwrap_or(1);
    let antenna = spec.antenna.unwrap_or(0);
    let subslot = spec.subslot.unwrap_or(0);

    let hbytes = usize::from(hdrlen) * 4;
    let mut body = Vec::with_capacity(hbytes + payload_bytes.len().max(22));
    body.extend_from_slice(&[version, hdrlen, taptype, timeslot]);
    body.extend_from_slice(&arfcn.to_be_bytes());
    body.push(signaldbm);
    body.push(snr);
    body.extend_from_slice(&framenum.to_be_bytes());
    body.extend_from_slice(&[subtype, antenna, subslot, 0x00]);
    body.resize(hbytes, 0);
    if payload_bytes.is_empty() {
        body.resize(hbytes + 22, 0);
    } else {
        body.extend_from_slice(payload_bytes);
    }
    body
}
