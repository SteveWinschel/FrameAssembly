//! IEC 61850-90-5 Routable Sampled Values (R-SV) (`rsv`) Layer 7 wire payload builder.
//!
//! Standard: IEC 61850-90-5:2012 (<https://webstore.iec.ch/publication/6024>).

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::RsvSpec;
use crate::builders::WireContext;
use crate::builders::carriers::wrap_der_tlv;

/// Default zero-modifier `rsv` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x01, 0x40, 0xA2, 0x18, 0x00, 0x00, 0x00, 0x30, 0x00, 0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0xA2, 0x00, 0x00, 0x00, 0x1C, 0x60, 0x15, 0x80, 0x01, 0x01, 0xA2, 0x10, 0x30, 0x0E, 0x80, 0x04,
    0x53, 0x56, 0x30, 0x31, 0x82, 0x02, 0x00, 0x01, 0x83, 0x02, 0x00, 0x01,
];

/// Builds a `rsv` wire payload from `spec` and `payload_bytes`.
pub fn build_rsv_payload(
    _ctx: &WireContext<'_>,
    spec: &RsvSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    if *spec == RsvSpec::default() {
        let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
        body.extend_from_slice(DEFAULT_BODY);
        body.extend_from_slice(payload_bytes);
        return body;
    }

    let raw_svid = spec.svid.unwrap_or("SV01");
    let svid = crate::parser::unescape_string(raw_svid).unwrap_or_else(|_| String::from(raw_svid));
    let smpcnt = spec.smpcnt.unwrap_or(1);
    let confrev = spec.confrev.unwrap_or(1);
    let smpsynch = spec.smpsynch.unwrap_or(0);

    let mut asdu_inner = Vec::with_capacity(16 + svid.len());
    asdu_inner.extend_from_slice(&wrap_der_tlv(0x80, svid.as_bytes()));
    asdu_inner.extend_from_slice(&wrap_der_tlv(0x82, &smpcnt.to_be_bytes()));
    if confrev <= u32::from(u16::MAX) {
        asdu_inner.extend_from_slice(&wrap_der_tlv(0x83, &(confrev as u16).to_be_bytes()));
    } else {
        asdu_inner.extend_from_slice(&wrap_der_tlv(0x83, &confrev.to_be_bytes()));
    }
    if smpsynch != 0 {
        asdu_inner.extend_from_slice(&wrap_der_tlv(0x85, &[smpsynch]));
    }
    let asdu = wrap_der_tlv(0x30, &asdu_inner);
    let seq_asdu = wrap_der_tlv(0xA2, &asdu);
    let mut sav_inner = Vec::with_capacity(3 + seq_asdu.len());
    sav_inner.extend_from_slice(&[0x80, 0x01, 0x01]);
    sav_inner.extend_from_slice(&seq_asdu);
    let sav_pdu = wrap_der_tlv(0x60, &sav_inner);

    let mut out = Vec::with_capacity(37 + sav_pdu.len() + payload_bytes.len());
    out.extend_from_slice(&DEFAULT_BODY[..37]);
    out[0] = spec.li.unwrap_or(1);
    out[1] = spec.ti.unwrap_or(0x40);
    out[2] = spec.si.unwrap_or(0xA2);
    out[8..12].copy_from_slice(&spec.spduseq.unwrap_or(1).to_be_bytes());
    out[12..14].copy_from_slice(&spec.vernum.unwrap_or(1).to_be_bytes());
    out[14..18].copy_from_slice(&spec.timeofkey.unwrap_or(0).to_be_bytes());
    out[18..20].copy_from_slice(&spec.timetonext.unwrap_or(0).to_be_bytes());
    out[20..22].copy_from_slice(&spec.secflags.unwrap_or(0).to_be_bytes());
    out[22..26].copy_from_slice(&spec.keyid.unwrap_or(0).to_be_bytes());
    if sav_pdu.len() != 23 {
        let plen = u32::try_from(sav_pdu.len().saturating_add(5)).unwrap_or(u32::MAX);
        out[33..37].copy_from_slice(&plen.to_be_bytes());
        let spdu_len = u32::try_from(25usize.saturating_add(sav_pdu.len())).unwrap_or(u32::MAX);
        out[4..8].copy_from_slice(&spdu_len.to_be_bytes());
    }
    out.extend_from_slice(&sav_pdu);
    out.extend_from_slice(payload_bytes);
    out
}
