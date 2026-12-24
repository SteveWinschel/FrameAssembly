//! PacketCable MTA FQDN (`pktcmtafqdn`) wire payload builder.
//!
//! Standard: PacketCable PKT-SP-SEC.

use crate::ast::PktcmtafqdnSpec;
use crate::builders::WireContext;
use alloc::vec::Vec;
use core::net::IpAddr;

/// Builds a `pktcmtafqdn` wire payload from `spec` and `payload_bytes`.
pub fn build_pktcmtafqdn_payload(
    _ctx: &WireContext<'_>,
    spec: &PktcmtafqdnSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let mut apptag = 0x6Au8;
    if spec.apreq {
        apptag = 0x6A;
    }
    if spec.aprep {
        apptag = 0x6B;
    }
    if let Some(a) = spec.apptag {
        apptag = a;
    }
    let krb = spec.krbbytes.as_deref().unwrap_or(&[0x00]);
    let mut body = Vec::with_capacity(2 + krb.len() + payload_bytes.len());
    body.push(apptag);
    body.extend_from_slice(krb);
    if let Some(s) = spec.fqdn {
        let len = s.len().min(255);
        body.extend_from_slice(&[0x01, len as u8]);
        body.extend_from_slice(&s.as_bytes()[..len]);
    }
    if let Some(s) = spec.realm {
        let len = s.len().min(255);
        body.extend_from_slice(&[0x02, len as u8]);
        body.extend_from_slice(&s.as_bytes()[..len]);
    }
    if let Some(IpAddr::V4(v4)) = spec.mtaip {
        body.extend_from_slice(&[0x03, 0x04]);
        body.extend_from_slice(&v4.octets());
    }
    if let Some(mac) = spec.mtamac {
        body.extend_from_slice(&[0x04, 0x06]);
        body.extend_from_slice(&mac);
    }
    if let Some(cid) = spec.corrid
        && cid != 0
    {
        body.extend_from_slice(&[0x05, 0x04]);
        body.extend_from_slice(&cid.to_be_bytes());
    }
    if let Some(mv) = spec.msgver
        && mv != 1
    {
        body.extend_from_slice(&[0x06, 0x01, mv]);
    }
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    body
}
