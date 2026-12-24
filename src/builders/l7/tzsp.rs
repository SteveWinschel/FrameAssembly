//! Tazmen Sniffer Protocol (TZSP) (`tzsp`) wire payload builder.
//!
//! Standard: Tazmen Sniffer Protocol v1 (MikroTik/Network Sensors, UDP 37008).

use alloc::vec::Vec;

use crate::ast::TzspSpec;
use crate::builders::WireContext;

/// Default zero-modifier `tzsp` payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x01, 0x00, 0x00, 0x01, 0x01, 0x02, 0x00, 0x00, 0x00, 0x00, 0x02, 0x02, 0x00, 0x00, 0x00, 0x00,
    0x01, 0x08, 0x00, 0x45, 0x00, 0x00, 0x1c, 0x00, 0x01, 0x00, 0x00, 0x40, 0x11, 0x66, 0xce, 0x0a,
    0x00, 0x00, 0x01, 0x0a, 0x00, 0x00, 0x02, 0x04, 0xd2, 0x16, 0x2e, 0x00, 0x08, 0x00, 0x00,
];

/// Builds a `tzsp` wire payload from `spec` and `payload_bytes`.
pub fn build_tzsp_payload(
    _ctx: &WireContext<'_>,
    spec: &TzspSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    if *spec == TzspSpec::default() {
        let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
        body.extend_from_slice(DEFAULT_BODY);
        body.extend_from_slice(payload_bytes);
        return body;
    }

    let inner = spec.innerhex.as_deref().unwrap_or(&DEFAULT_BODY[5..]);
    let mut out = Vec::with_capacity(32 + inner.len() + payload_bytes.len());
    out.push(spec.tzspver.unwrap_or(1));
    out.push(spec.tzsptype.unwrap_or(0));
    out.extend_from_slice(&spec.encap.unwrap_or(1).to_be_bytes());

    if let Some(rssi) = spec.rssi
        && rssi != 0
    {
        out.extend_from_slice(&[10, 1, rssi as u8]);
    }
    if let Some(snr) = spec.snr
        && snr != 0
    {
        out.extend_from_slice(&[11, 1, snr]);
    }
    if let Some(rate) = spec.rate
        && rate != 0
    {
        out.extend_from_slice(&[12, 1, rate]);
    }
    if let Some(ts) = spec.timestamp
        && ts != 0
    {
        out.extend_from_slice(&[13, 4]);
        out.extend_from_slice(&ts.to_be_bytes());
    }
    if let Some(fcs) = spec.fcsstatus
        && fcs != 0
    {
        out.extend_from_slice(&[17, 1, fcs]);
    }
    if let Some(ch) = spec.channel
        && ch != 0
    {
        out.extend_from_slice(&[18, 1, ch]);
    }
    if let Some(mac) = spec.sensormac
        && mac != [0; 6]
    {
        out.extend_from_slice(&[60, 6]);
        out.extend_from_slice(&mac);
    }

    out.push(0x01);
    out.extend_from_slice(inner);
    out.extend_from_slice(payload_bytes);
    out
}
