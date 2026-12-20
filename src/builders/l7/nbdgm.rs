//! NetBIOS Datagram Service (NBDGM, RFC 1001 / RFC 1002) Layer 7 wire builder.
//!
//! Synthesizes RFC 1001 / RFC 1002 NetBIOS Datagram Service (`nbdgm`) frames over UDP port
//! `138`. Constructs the 10-byte common NBDGM header (`MsgType`, `Flags`, `DGM_ID`, `SOURCE_IP`,
//! `SOURCE_PORT`), extended datagram length/offset fields and 34-byte RFC 1001 First-Level
//! Encoded `srcname` and `dstname` labels for `0x10..=0x12`, error codes for `0x13`, and query
//! destination names for `0x14`.
//!
//! Canonical `.frasm` syntax:
//! `a -> b nbdgm [directunique | directgroup | broadcast | error | queryreq] [dgmid <u16>] [srcname "<str>"] [dstname "<str>"]`

use alloc::vec::Vec;
use core::net::IpAddr;

use crate::ast::NbdgmSpec;
use crate::builders::WireContext;

use super::nbss::encode_netbios_first_level;

/// Builds an RFC 1001 / RFC 1002 NetBIOS Datagram Service (`nbdgm`) Layer 7 payload.
pub fn build_nbdgm_payload(ctx: &WireContext, spec: &NbdgmSpec, payload_bytes: &[u8]) -> Vec<u8> {
    let mode = spec.msg_type.unwrap_or("directunique");
    let dgm_id = spec.dgm_id.unwrap_or(1);
    let src_name = spec.src_name.unwrap_or("WORKSTATION");
    let dst_name = spec.dst_name.unwrap_or("SERVER");

    let msg_type: u8 = match mode {
        "directgroup" => 0x11,
        "broadcast" => 0x12,
        "error" => 0x13,
        "queryreq" => 0x14,
        _ => 0x10,
    };

    let src_ip4 = match ctx.src_ip {
        IpAddr::V4(v4) if !v4.is_unspecified() => v4.octets(),
        _ => [10, 0, 0, 1],
    };

    let mut out = Vec::with_capacity(88 + payload_bytes.len());
    out.push(msg_type);
    out.push(0x02); // Flags: First fragment = 1, More fragments = 0
    out.extend_from_slice(&dgm_id.to_be_bytes());
    out.extend_from_slice(&src_ip4);
    out.extend_from_slice(&138_u16.to_be_bytes());

    match msg_type {
        0x13 => {
            out.push(0x82); // Error Code: Destination Name Not Present
            if !payload_bytes.is_empty() {
                out.extend_from_slice(payload_bytes);
            }
        }
        0x14 => {
            out.extend_from_slice(&encode_netbios_first_level(dst_name, 0x20));
            if !payload_bytes.is_empty() {
                out.extend_from_slice(payload_bytes);
            }
        }
        _ => {
            let dgm_len =
                (68usize.saturating_add(payload_bytes.len())).min(usize::from(u16::MAX)) as u16;
            out.extend_from_slice(&dgm_len.to_be_bytes());
            out.extend_from_slice(&0_u16.to_be_bytes()); // Packet Offset
            out.extend_from_slice(&encode_netbios_first_level(src_name, 0x20));
            out.extend_from_slice(&encode_netbios_first_level(dst_name, 0x20));
            if !payload_bytes.is_empty() {
                out.extend_from_slice(payload_bytes);
            }
        }
    }

    out
}
