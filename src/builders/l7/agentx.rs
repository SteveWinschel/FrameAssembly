//! Agent Extensibility Protocol (`agentx`, RFC 2741) Layer 7 wire builder.
//!
//! Synthesizes RFC 2741 SNMP Agent Extensibility (`agentx`) PDUs carried over TCP port `705`
//! (or UDP port `705`). Serializes the 20-byte AgentX header (`version = 1`, `type`,
//! `NETWORK_BYTE_ORDER` flag `0x10`, `sessionID`, `transactionID`, `packetID`, `payload_length`)
//! and valid RFC 2741 bodies for `open` (`1`), `close` (`2`), `register` (`3`), `notify` (`12`),
//! `ping` (`13`), and `response` (`18`) PDUs.
//!
//! Canonical `.frasm` syntax:
//! `a -> b agentx [open | close | register | notify | ping | response] [sessionid <u32>] [transid <u32>] [pktid <u32>] [oid <oid>]`

use alloc::vec::Vec;

use crate::ast::AgentxSpec;
use crate::builders::WireContext;

/// Encodes a dotted OID string into RFC 2741 AgentX Object Identifier wire format (`4 + 4*n` bytes).
fn encode_agentx_oid(oid_str: &str) -> Vec<u8> {
    let mut subids: Vec<u32> = oid_str
        .trim()
        .trim_start_matches('.')
        .split('.')
        .filter(|part| !part.is_empty())
        .filter_map(|part| part.parse::<u32>().ok())
        .take(255)
        .collect();
    if subids.is_empty() {
        subids = alloc::vec![1, 3, 6, 1, 4, 1];
    }

    let mut out = Vec::with_capacity(4 + subids.len() * 4);
    out.push(subids.len() as u8);
    out.push(0x00); // prefix = 0 (full subid list)
    out.push(0x00); // include = 0
    out.push(0x00); // reserved
    for subid in subids {
        out.extend_from_slice(&subid.to_be_bytes());
    }
    out
}

/// Builds an RFC 2741 SNMP AgentX (`agentx`) Layer 7 payload (`port == 705`).
pub fn build_agentx_payload(
    _ctx: &WireContext,
    spec: &AgentxSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let mode = spec.pdu_type.unwrap_or("open");
    let session_id = spec.session_id.unwrap_or(1);
    let trans_id = spec.trans_id.unwrap_or(1);
    let pkt_id = spec.pkt_id.unwrap_or(1);
    let oid_wire = encode_agentx_oid(spec.oid.unwrap_or("1.3.6.1.4.1"));

    let (pdu_type, body): (u8, Vec<u8>) = match mode {
        "close" => (2, alloc::vec![1, 0, 0, 0]),
        "register" => {
            let mut body_bytes = Vec::with_capacity(4 + oid_wire.len());
            body_bytes.extend_from_slice(&[5, 127, 0, 0]); // Timeout=5, Priority=127, RangeSubid=0, Res=0
            body_bytes.extend_from_slice(&oid_wire);
            (3, body_bytes)
        }
        "notify" => {
            // Single Integer32 VarBind (`type = 2`, `res = 0`, `name = oid`, `val = 1`).
            let mut body_bytes = Vec::with_capacity(8 + oid_wire.len());
            body_bytes.extend_from_slice(&2_u16.to_be_bytes());
            body_bytes.extend_from_slice(&0_u16.to_be_bytes());
            body_bytes.extend_from_slice(&oid_wire);
            body_bytes.extend_from_slice(&1_u32.to_be_bytes());
            (12, body_bytes)
        }
        "ping" => (13, Vec::new()),
        "response" => {
            let mut body_bytes = Vec::with_capacity(8);
            body_bytes.extend_from_slice(&1000_u32.to_be_bytes()); // sysUpTime
            body_bytes.extend_from_slice(&0_u16.to_be_bytes()); // res.error = noAgentXError
            body_bytes.extend_from_slice(&0_u16.to_be_bytes()); // res.index
            (18, body_bytes)
        }
        _ => {
            // OpenPDU: timeout=5, res(3), oid, descr="agentx" (4B len=6 + 6B + 2B pad).
            let mut body_bytes = Vec::with_capacity(16 + oid_wire.len());
            body_bytes.extend_from_slice(&[5, 0, 0, 0]);
            body_bytes.extend_from_slice(&oid_wire);
            body_bytes.extend_from_slice(&6_u32.to_be_bytes());
            body_bytes.extend_from_slice(b"agentx\x00\x00");
            (1, body_bytes)
        }
    };

    let mut out = Vec::with_capacity(20 + body.len() + payload_bytes.len());
    out.push(0x01); // Version 1
    out.push(pdu_type);
    out.push(0x10); // Flags: NETWORK_BYTE_ORDER (big-endian)
    out.push(0x00); // Reserved
    out.extend_from_slice(&session_id.to_be_bytes());
    out.extend_from_slice(&trans_id.to_be_bytes());
    out.extend_from_slice(&pkt_id.to_be_bytes());
    out.extend_from_slice(&(body.len() as u32).to_be_bytes());
    out.extend_from_slice(&body);

    if !payload_bytes.is_empty() {
        out.extend_from_slice(payload_bytes);
    }
    out
}
