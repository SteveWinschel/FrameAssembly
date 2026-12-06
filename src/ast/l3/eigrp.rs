//! Enhanced Interior Gateway Routing Protocol (RFC 7868) AST node definitions.
//!
//! This module defines [`EigrpSpec`], representing Enhanced Interior Gateway Routing Protocol
//! packets encapsulated directly over IPv4 or IPv6 using IP protocol number `88`. By default,
//! EIGRP packets emit with hop limit / TTL `2`, target multicast destinations `224.0.0.10`
//! (IPv4) or `ff02::a` (IPv6), carry a valid RFC 1071 header checksum over the EIGRP PDU, and
//! include the Parameters Type-Length-Value tuple (`0x0001`).

/// Enhanced Interior Gateway Routing Protocol (RFC 7868, IP protocol `88`) packet specification.
///
/// Syntax mapping: `eigrp [hello|update|query|reply|ack] [asnum <u32>] [seq <u32>] [acknum <u32>] [k1 <u8>] [holdtime <u16>]`
#[doc(alias = "eigrp")]
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EigrpSpec<'a> {
    /// EIGRP packet opcode name (`hello`, `update`, `query`, `reply`, or `ack`; default `hello`).
    pub msg_type: Option<&'a str>,
    /// Autonomous System number (`asnum <u32>`, written as 16-bit wire AS, default `100`).
    pub as_num: Option<u32>,
    /// 32-bit EIGRP reliable-delivery sequence number (`seq <u32>`, default `0` for hello/ack, `1` for update/query/reply).
    pub seq: Option<u32>,
    /// 32-bit EIGRP acknowledgment number (`acknum <u32>`, default `0`, or `1` when `ack` opcode is selected).
    pub ack_num: Option<u32>,
    /// 8-bit K1 bandwidth metric weight in Parameters TLV `0x0001` (`k1 <u8>`, default `1`).
    pub k1: Option<u8>,
    /// 16-bit neighbor hold time in seconds within Parameters TLV `0x0001` (`holdtime <u16>`, default `15`).
    pub hold_time: Option<u16>,
}
