//! SAP HANA SQL Command Network Protocol (`saphdb`) wire payload builder.
//!
//! Standard: SAP HANA SQL Command Network Protocol Specification.

use alloc::vec::Vec;

use crate::ast::SaphdbSpec;
use crate::builders::WireContext;

/// Default zero-modifier `saphdb` payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x18, 0x00, 0x00, 0x00,
    0x18, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x18, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// Builds a `saphdb` wire payload from `spec` and `payload_bytes`.
pub fn build_saphdb_payload(
    _ctx: &WireContext<'_>,
    spec: &SaphdbSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    if *spec == SaphdbSpec::default() {
        let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
        body.extend_from_slice(DEFAULT_BODY);
        body.extend_from_slice(payload_bytes);
        return body;
    }

    let mut frame = DEFAULT_BODY.to_vec();
    frame[0..8].copy_from_slice(&spec.sessionid.unwrap_or(1).to_le_bytes());
    frame[8..12].copy_from_slice(&spec.packetcount.unwrap_or(1).to_le_bytes());
    frame[12..16].copy_from_slice(&spec.varpartlen.unwrap_or(24).to_le_bytes());
    frame[16..20].copy_from_slice(&spec.varpartsize.unwrap_or(24).to_le_bytes());
    frame[20..22].copy_from_slice(&spec.numsegm.unwrap_or(1).to_le_bytes());
    frame[22] = spec.packetopts.unwrap_or(0);
    frame[32..36].copy_from_slice(&spec.segmlen.unwrap_or(24).to_le_bytes());
    frame[36..40].copy_from_slice(&spec.segmofs.unwrap_or(0).to_le_bytes());
    frame[40..42].copy_from_slice(&spec.numparts.unwrap_or(1).to_le_bytes());
    frame[42..44].copy_from_slice(&spec.segmnum.unwrap_or(1).to_le_bytes());
    frame[44] = spec.segmkind.unwrap_or(0);
    frame[45] = spec.msgtype.unwrap_or(0);
    frame[46] = spec.commit.unwrap_or(0);
    frame.extend_from_slice(payload_bytes);
    frame
}
