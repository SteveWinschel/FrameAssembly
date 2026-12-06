//! OpenVPN wire protocol AST node definitions.
//!
//! This module defines [`OpenvpnSpec`], representing OpenVPN control-plane and data-channel packets
//! transmitted over UDP port `1194` by default or over TCP port `1194` with a 2-byte big-endian
//! length prefix when `transport tcp` is specified (and SCTP via `transport sctp`). Supported
//! opcodes cover `hardresetclientv2`, `hardresetserverv2`, `controlv1`, `ackv1`, `datav1`, and `datav2`.

/// OpenVPN wire protocol (UDP/TCP port `1194`) packet specification.
///
/// Syntax mapping: `openvpn [hardresetclientv2|hardresetserverv2|controlv1|ackv1|datav1|datav2] [keyid <0..=7>] [sessionid <u64>] [pktid <u32>] [peerid <u32>]`
#[doc(alias = "openvpn")]
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct OpenvpnSpec<'a> {
    /// OpenVPN packet opcode keyword (`hardresetclientv2`, `hardresetserverv2`, `controlv1`, `ackv1`, `datav1`, or `datav2`; default `hardresetclientv2`).
    pub msg_type: Option<&'a str>,
    /// 3-bit key identifier encoded into the low bits of the opcode byte (`keyid <0..=7>`, default `0`).
    pub key_id: Option<u8>,
    /// 64-bit OpenVPN control/reset/ack session identifier (`sessionid <u64>`, default `1`).
    pub session_id: Option<u64>,
    /// 32-bit packet identifier for control and data channel ordering (`pktid <u32>`, default `1`).
    pub pkt_id: Option<u32>,
    /// 24-bit peer identifier carried in `P_DATA_V2` (`datav2`) headers (`peerid <u32>`, default `1`).
    pub peer_id: Option<u32>,
}
