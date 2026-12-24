//! CORBA Unreliable Multicast GIOP (MIOP) (`miop`) Layer 7 wire payload builder.
//!
//! Standard: OMG CORBA Unreliable Multicast Inter-ORB Protocol (MIOP / UMIOP).

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::MiopSpec;
use crate::builders::WireContext;

/// Default zero-modifier `miop` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x4D, 0x49, 0x4F, 0x50, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01,
    0x00, 0x00, 0x00, 0x04, 0x69, 0x64, 0x30, 0x31,
];

/// Builds a `miop` wire payload from `spec` and `payload_bytes`.
pub fn build_miop_payload(
    _ctx: &WireContext<'_>,
    spec: &MiopSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    if *spec == MiopSpec::default() {
        let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
        body.extend_from_slice(DEFAULT_BODY);
        body.extend_from_slice(payload_bytes);
        return body;
    }

    let raw_id = spec.uniqueid.unwrap_or("id01");
    let uid = crate::parser::unescape_string(raw_id).unwrap_or_else(|_| String::from(raw_id));
    let uid_bytes = uid.as_bytes();
    let uid_len = uid_bytes.len().min(252);
    let mut out = Vec::with_capacity(20 + uid_len + payload_bytes.len());
    out.extend_from_slice(b"MIOP");
    out.push(spec.version.unwrap_or(0x10));
    out.push(spec.flags.unwrap_or(0));
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&spec.pktnum.unwrap_or(0).to_be_bytes());
    out.extend_from_slice(&spec.numpkts.unwrap_or(1).to_be_bytes());
    out.extend_from_slice(&(u32::try_from(uid_len).unwrap_or(0)).to_be_bytes());
    out.extend_from_slice(&uid_bytes[..uid_len]);
    out.extend_from_slice(payload_bytes);
    out
}
