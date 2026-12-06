//! LonTalk / CEA-852 CNIP (`lon`) Layer 7 PCAP-to-`.frasm` decompiler.
//!
//! This module implements the fuzz-safe reverse dissector for CEA-852 CNIP frames over UDP port
//! `1628` and universal L4 transport carriers. It validates the 20-byte big-endian CEA-852 header,
//! identifies `data`, `config`, `statusreq`, and `statusresp` packet types, extracts `sessionid`,
//! LonTalk `subnet`/`node` addressing, and residual APDU bytes while eliding defaults for 1:1
//! roundtrip `.frasm` reconstruction.

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;

use crate::ast::{Protocol, TransportProto};
use crate::builders::l7::lon::{
    CEA852_VERSION, CNIP_PKT_CONFIG, CNIP_PKT_DATA, CNIP_PKT_STATUS_REQ, CNIP_PKT_STATUS_RESP,
    DEFAULT_NODE, DEFAULT_SESSION_ID, DEFAULT_SUBNET, LONTALK_NPDU_CTRL,
};
use crate::reverse::{ProtocolDissection, sd_tp};

/// Dissects a CEA-852 CNIP / LonTalk UDP payload into canonical `.frasm` tokens.
pub(crate) fn dissect_lon(
    transport: TransportProto,
    src_port: u16,
    dst_port: u16,
    payload: &[u8],
) -> Option<ProtocolDissection> {
    let explicit_transport = if transport.is_universal_carrier() {
        Some(transport)
    } else if transport == TransportProto::Udp {
        None
    } else {
        return None;
    };

    if src_port != 1628 && dst_port != 1628 && !transport.is_universal_carrier() {
        return None;
    }

    if payload.len() < 20 || payload[2] != CEA852_VERSION {
        return None;
    }
    let total_len = usize::from(super::checked_be_u16(payload, 0)?);
    if total_len != payload.len() {
        return None;
    }

    let pkt_type = payload[3];
    let session_id = super::checked_be_u32(payload, 8)?;
    let body = payload.get(20..)?;

    let mut tokens = String::from("lon");
    let mut residual = Vec::new();

    match pkt_type {
        CNIP_PKT_DATA => {
            if body.len() < 8 || body[1] != LONTALK_NPDU_CTRL {
                return None;
            }
            if session_id != DEFAULT_SESSION_ID {
                let _ = write!(tokens, " sessionid {}", session_id);
            }
            let subnet = body[4];
            let node = body[5];
            if subnet != DEFAULT_SUBNET {
                let _ = write!(tokens, " subnet {}", subnet);
            }
            if node != DEFAULT_NODE {
                let _ = write!(tokens, " node {}", node);
            }
            let apdu = body.get(7..)?;
            if apdu != [0x00] {
                residual = apdu.to_vec();
            }
        }
        CNIP_PKT_CONFIG => {
            tokens.push_str(" config");
            if session_id != DEFAULT_SESSION_ID {
                let _ = write!(tokens, " sessionid {}", session_id);
            }
            residual = body.to_vec();
        }
        CNIP_PKT_STATUS_REQ => {
            tokens.push_str(" statusreq");
            if session_id != DEFAULT_SESSION_ID {
                let _ = write!(tokens, " sessionid {}", session_id);
            }
            residual = body.to_vec();
        }
        CNIP_PKT_STATUS_RESP => {
            tokens.push_str(" statusresp");
            if session_id != DEFAULT_SESSION_ID {
                let _ = write!(tokens, " sessionid {}", session_id);
            }
            residual = body.to_vec();
        }
        _ => return None,
    }

    Some(sd_tp(Protocol::Lon, tokens, residual, explicit_transport))
}
