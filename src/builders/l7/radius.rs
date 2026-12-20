//! Remote Authentication Dial-In User Service (RADIUS) (RFC 2865 / RFC 2866 / RFC 5176 Dynamic Authorization) Layer 7 wire packet builder.
//!
//! This module synthesizes deterministic on-the-wire Remote Authentication Dial-In User Service
//! (RADIUS) frames over UDP port 1812 (Authentication), UDP port 1813 (Accounting), and UDP
//! port 3799 (RFC 5176 Disconnect and Change-of-Authorization). The wire encoder constructs a
//! 20-byte fixed RADIUS header (8-bit Code: 1 Access-Request, 2 Access-Accept, 3 Access-Reject,
//! 4 Accounting-Request, 5 Accounting-Response, 11 Access-Challenge, 40 Disconnect-Request,
//! 41 Disconnect-ACK, 42 Disconnect-NAK, 43 CoA-Request, 44 CoA-ACK, 45 CoA-NAK; 8-bit
//! Identifier; 16-bit big-endian Length; 16-byte Request/Response Authenticator) followed by TLV
//! Attribute-Value Pairs (AVPs: Type 1 User-Name, Type 4 NAS-IP-Address, Type 6 Service-Type,
//! Type 8 Framed-IP-Address). When optional fields in [`RadiusSpec`] are omitted in the `.frasm`
//! source, RFC-compliant default values are automatically populated.
//!
//! Canonical `.frasm` syntax:
//! `a -> b radius [accessrequest | accessaccept | accessreject | accesschallenge | accountingrequest | accountingresponse | disconnectrequest | disconnectack | disconnectnak | coarequest | coaack | coanak | code <str>] [id <u8>] [user <str>] [nasip <ip>] [servicetype <u32>] [framedip <ip>] [callingid <str>] [calledid <str>] [hostname <str>]`

use crate::ast::*;
use crate::builders::WireContext;
use alloc::vec::Vec;
use core::net::IpAddr;

/// Builds an RFC 2865 / RFC 2866 / RFC 5176 RADIUS packet payload and returns payload and UDP port (`1812`, `1813`, or `3799`).
/// Syntax mapping: `radius [accessrequest | accessaccept | accessreject | accesschallenge | accountingrequest | accountingresponse | disconnectrequest | disconnectack | disconnectnak | coarequest | coaack | coanak | code <str>] [id <u8>] [user <str>] [nasip <ip>] [servicetype <u32>] [framedip <ip>]`
#[doc(alias = "RADIUS")]
#[doc(alias = "RFC2865")]
#[doc(alias = "RFC2866")]
#[doc(alias = "RFC5176")]
#[doc(alias = "NAS_IP")]
#[doc(alias = "FRAMED_IP")]
pub fn build_radius_payload(
    ctx: &WireContext,
    spec: &RadiusSpec,
    payload_bytes: &[u8],
) -> (Vec<u8>, u16) {
    let code_norm = spec
        .code
        .unwrap_or("accessrequest")
        .to_ascii_uppercase()
        .replace(['_', '-'], "");
    let (code, dport) = match code_norm.as_str() {
        "ACCESSREQUEST" => (1u8, 1812u16),
        "ACCESSACCEPT" => (2u8, 1812u16),
        "ACCESSREJECT" => (3u8, 1812u16),
        "ACCOUNTINGREQUEST" => (4u8, 1813u16),
        "ACCOUNTINGRESPONSE" => (5u8, 1813u16),
        "ACCESSCHALLENGE" => (11u8, 1812u16),
        "DISCONNECTREQUEST" => (40u8, 3799u16),
        "DISCONNECTACK" => (41u8, 3799u16),
        "DISCONNECTNAK" => (42u8, 3799u16),
        "COAREQUEST" => (43u8, 3799u16),
        "COAACK" => (44u8, 3799u16),
        "COANAK" => (45u8, 3799u16),
        _ => (1u8, 1812u16),
    };

    let id = spec.id.unwrap_or(1);
    let mut avps = Vec::new();

    // User-Name (Type 1)
    let user = spec.user.unwrap_or("user");
    let user_bytes = user.as_bytes();
    let user_slice = &user_bytes[..user_bytes.len().min(253)];
    avps.push(1); // Type 1
    avps.push((user_slice.len() + 2) as u8);
    avps.extend_from_slice(user_slice);

    // NAS-IP-Address (Type 4) or NAS-IPv6-Address (Type 95, RFC 3162).
    // Include `ctx.src_ip` on client/dynamic requests when omitted.
    let eff_nas_ip = spec.nas_ip.or_else(|| {
        if matches!(code, 1 | 4 | 40 | 43) && !ctx.src_ip.is_unspecified() {
            Some(ctx.src_ip)
        } else {
            None
        }
    });
    match eff_nas_ip {
        Some(IpAddr::V4(v4)) => {
            avps.push(4);
            avps.push(6);
            avps.extend_from_slice(&v4.octets());
        }
        Some(IpAddr::V6(v6)) => {
            avps.push(95);
            avps.push(18);
            avps.extend_from_slice(&v6.octets());
        }
        None => {}
    }

    // Service-Type (Type 6)
    if let Some(service_type) = spec.service_type {
        avps.push(6);
        avps.push(6);
        avps.extend_from_slice(&service_type.to_be_bytes());
    }

    // Framed-IP-Address (Type 8) or Framed-IPv6-Address (Type 168, RFC 6911)
    match spec.framed_ip {
        Some(IpAddr::V4(v4)) => {
            avps.push(8);
            avps.push(6);
            avps.extend_from_slice(&v4.octets());
        }
        Some(IpAddr::V6(v6)) => {
            avps.push(168);
            avps.push(18);
            avps.extend_from_slice(&v6.octets());
        }
        None => {}
    }

    // Called-Station-Id (Type 30), Calling-Station-Id (Type 31), NAS-Identifier (Type 32)
    for (avp_type, val_opt) in [
        (30u8, spec.called_id),
        (31u8, spec.calling_id),
        (32u8, spec.hostname),
    ] {
        if let Some(val) = val_opt {
            let raw = val.as_bytes();
            let slice = &raw[..raw.len().min(253)];
            avps.push(avp_type);
            avps.push((slice.len() + 2) as u8);
            avps.extend_from_slice(slice);
        }
    }

    if !payload_bytes.is_empty() {
        if is_valid_radius_avps(payload_bytes) {
            avps.extend_from_slice(payload_bytes);
        } else {
            for chunk in payload_bytes.chunks(253) {
                avps.push(18); // Reply-Message (Type 18, RFC 2865 §5.18)
                avps.push((chunk.len() + 2) as u8);
                avps.extend_from_slice(chunk);
            }
        }
    }

    let max_avps = usize::from(u16::MAX) - 20;
    if avps.len() > max_avps {
        avps.truncate(max_avps);
    }
    let total_len = (20 + avps.len()) as u16;
    let mut pkt = Vec::with_capacity(total_len as usize);
    pkt.push(code);
    pkt.push(id);
    pkt.extend_from_slice(&total_len.to_be_bytes());
    // 16-byte Authenticator
    pkt.extend_from_slice(&[
        0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0xde, 0xf0, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
        0x88,
    ]);
    pkt.extend_from_slice(&avps);

    (pkt, dport)
}

/// Checks whether `buf` is already a well-formed sequence of RFC 2865 RADIUS AVP TLVs.
fn is_valid_radius_avps(buf: &[u8]) -> bool {
    if buf.is_empty() {
        return false;
    }
    let mut pos = 0usize;
    while pos < buf.len() {
        let Some(&attr_type) = buf.get(pos) else {
            return false;
        };
        let Some(&len_u8) = buf.get(pos + 1) else {
            return false;
        };
        let attr_len = usize::from(len_u8);
        if attr_type == 0 || attr_len < 2 {
            return false;
        }
        let Some(next_pos) = pos.checked_add(attr_len) else {
            return false;
        };
        if next_pos > buf.len() {
            return false;
        }
        pos = next_pos;
    }
    pos == buf.len()
}
