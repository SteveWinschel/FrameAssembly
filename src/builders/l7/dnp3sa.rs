//! DNP3 Secure Authentication v5 (IEEE 1815-2012 §7) (`dnp3sa`) Layer 7 wire payload builder.
//!
//! Standard: IEEE Std 1815-2012 Clause 7 (<https://standards.ieee.org/ieee/1815/5268/>).

use alloc::vec::Vec;

use crate::ast::Dnp3saSpec;
use crate::builders::WireContext;

/// Default challenge/MAC data bytes.
pub(crate) const DEFAULT_MACDATA: &[u8] = &[0x01, 0x02, 0x03, 0x04];

/// Computes the IEEE 1815 DNP3 link-layer CRC-16 (reflected polynomial `0xA6BC`, inverted output).
pub(crate) fn dnp3_crc16(data: &[u8]) -> u16 {
    let mut crc = 0u16;
    for &byte in data {
        crc ^= u16::from(byte);
        for _ in 0..8 {
            crc = if (crc & 1) != 0 {
                (crc >> 1) ^ 0xA6BC
            } else {
                crc >> 1
            };
        }
    }
    !crc
}

/// Builds a `dnp3sa` wire payload from `spec` and `payload_bytes`.
pub fn build_dnp3sa_payload(
    _ctx: &WireContext<'_>,
    spec: &Dnp3saSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let srcaddr = spec.srcaddr.unwrap_or(2);
    let dstaddr = spec.dstaddr.unwrap_or(1);
    let appfunc = spec.appfunc.unwrap_or(0x81);
    let savar = spec.savar.unwrap_or(1);
    let challengeseq = spec.challengeseq.unwrap_or(1);
    let usrnum = spec.usrnum.unwrap_or(1);
    let macalg = spec.macalg.unwrap_or(4);
    let reason = spec.reason.unwrap_or(1);
    let macdata = spec.macdata.as_deref().unwrap_or(DEFAULT_MACDATA);

    let obj_len = u16::try_from(8usize.saturating_add(macdata.len())).unwrap_or(u16::MAX);
    let mut app = Vec::with_capacity(17 + macdata.len());
    app.extend_from_slice(&[0xC0, 0xC0, appfunc, 0x78, savar, 0x5B, 0x01]);
    app.extend_from_slice(&obj_len.to_le_bytes());
    // Matches DEFAULT_BODY byte ordering: challengeseq (BE32), usrnum (LE16), reason, macalg.
    app.extend_from_slice(&challengeseq.to_be_bytes());
    app.extend_from_slice(&usrnum.to_le_bytes());
    app.push(reason);
    app.push(macalg);
    app.extend_from_slice(macdata);

    let link_len = u8::try_from(5usize.saturating_add(app.len())).unwrap_or(255);
    let mut hdr = [0u8; 8];
    hdr[0] = 0x05;
    hdr[1] = 0x64;
    hdr[2] = link_len;
    hdr[3] = 0xC4;
    hdr[4..6].copy_from_slice(&dstaddr.to_le_bytes());
    hdr[6..8].copy_from_slice(&srcaddr.to_le_bytes());

    let mut out =
        Vec::with_capacity(10 + app.len() + (app.len() / 16 + 1) * 2 + payload_bytes.len());
    out.extend_from_slice(&hdr);
    out.extend_from_slice(&dnp3_crc16(&hdr).to_le_bytes());
    for chunk in app.chunks(16) {
        out.extend_from_slice(chunk);
        out.extend_from_slice(&dnp3_crc16(chunk).to_le_bytes());
    }
    if !payload_bytes.is_empty() {
        out.extend_from_slice(payload_bytes);
    }
    out
}
