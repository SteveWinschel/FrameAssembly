//! LonTalk / CEA-852 CNIP (`lon`) Layer 7 wire packet builder.
//!
//! This module synthesizes deterministic on-the-wire CEA-852 CNIP packets over UDP port `1628`
//! from [`LonSpec`]. Each frame begins with the 20-byte big-endian CEA-852 header (`len`,
//! `version = 1`, `pkt_type`, `ext_hdr`, `flags`, `vendor_code`, `session_id`, `seq_no`,
//! `timestamp`). `data` packets encapsulate a LonTalk PPDU + NPDU (`0x39`, subnet/node address,
//! 1-byte domain) + APDU, while `config`, `statusreq`, and `statusresp` emit control headers.
//!
//! Canonical `.frasm` syntax:
//! `a -> b lon [data|config|statusreq|statusresp] [sessionid <u32>] [subnet <u8>] [node <u8>]`

use alloc::vec::Vec;

use crate::ast::LonSpec;
use crate::builders::WireContext;

/// CEA-852 CNIP protocol version (`1`).
pub(crate) const CEA852_VERSION: u8 = 1;

/// CEA-852 CNIP packet type: LonTalk `Data` (`0x01`).
pub(crate) const CNIP_PKT_DATA: u8 = 0x01;

/// CEA-852 CNIP packet type: `StatusRequest` (`0x60`).
pub(crate) const CNIP_PKT_STATUS_REQ: u8 = 0x60;

/// CEA-852 CNIP packet type: `StatusResponse` (`0x70`).
pub(crate) const CNIP_PKT_STATUS_RESP: u8 = 0x70;

/// CEA-852 CNIP packet type: `ChannelConfiguration` (`0x71`).
pub(crate) const CNIP_PKT_CONFIG: u8 = 0x71;

/// Default CEA-852 session identifier (`1`).
pub(crate) const DEFAULT_SESSION_ID: u32 = 1;

/// Default LonTalk subnet identifier (`1`).
pub(crate) const DEFAULT_SUBNET: u8 = 1;

/// Default LonTalk node identifier (`2`).
pub(crate) const DEFAULT_NODE: u8 = 2;

/// LonTalk NPDU control byte (`0x39`: version 0, APDU format 3, subnet/node addr 2, 1-byte domain).
pub(crate) const LONTALK_NPDU_CTRL: u8 = 0x39;

/// Builds a CEA-852 CNIP / LonTalk UDP payload from [`LonSpec`].
pub fn build_lon_payload(ctx: &WireContext<'_>, spec: &LonSpec<'_>, payload: &[u8]) -> Vec<u8> {
    let _ = ctx;
    let session_id = spec.session_id.unwrap_or(DEFAULT_SESSION_ID);
    let subnet = spec.subnet.unwrap_or(DEFAULT_SUBNET);
    let node = spec.node.unwrap_or(DEFAULT_NODE);
    let pkt_type = match spec.msg_type {
        Some("config") => CNIP_PKT_CONFIG,
        Some("statusreq") => CNIP_PKT_STATUS_REQ,
        Some("statusresp") => CNIP_PKT_STATUS_RESP,
        _ => CNIP_PKT_DATA,
    };

    let mut body = Vec::with_capacity(16 + payload.len());
    if pkt_type == CNIP_PKT_DATA {
        body.extend_from_slice(&[
            0x00,
            LONTALK_NPDU_CTRL,
            subnet,
            0x81,
            subnet,
            node,
            0x00,
        ]);
        if payload.is_empty() {
            body.push(0x00);
        } else {
            body.extend_from_slice(payload);
        }
    } else if !payload.is_empty() {
        body.extend_from_slice(payload);
    }

    let total_len = u16::try_from(20usize.saturating_add(body.len())).unwrap_or(u16::MAX);
    let body_cap = usize::from(total_len).saturating_sub(20);

    let mut out = Vec::with_capacity(usize::from(total_len));
    out.extend_from_slice(&total_len.to_be_bytes());
    out.push(CEA852_VERSION);
    out.push(pkt_type);
    out.push(0x00);
    out.push(0x00);
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&session_id.to_be_bytes());
    out.extend_from_slice(&1u32.to_be_bytes());
    out.extend_from_slice(&0u32.to_be_bytes());
    out.extend_from_slice(&body[..body.len().min(body_cap)]);
    out
}
