//! MTP3 User Adaptation Layer (M3UA, RFC 4666) Abstract Syntax Tree (AST) definitions.
//!
//! This module defines [`M3uaSpec`], the zero-copy AST representation of a SIGTRAN M3UA
//! signaling message transported over SCTP port `2905` with Payload Protocol Identifier `3`.
//! RFC 4666 carries SS7 MTP3 user part messages (SCCP, ISUP) and ASP state maintenance PDUs
//! inside an 8-byte common header (`version = 1`, `reserved = 0`, message class, message type,
//! padded 32-bit length) followed by 4-byte-aligned Variable Length Parameter TLVs.

/// MTP3 User Adaptation Layer (M3UA, RFC 4666) protocol specification.
///
/// Syntax mapping: `m3ua [aspup | aspupack | aspactive | aspactiveack | beat | beatack | data] [routingctx <u32>] [opc <u32>] [dpc <u32>]`
#[doc(alias = "m3ua")]
#[doc(alias = "SIGTRAN")]
#[doc(alias = "RFC 4666")]
#[doc(alias = "2905")]
#[doc(alias = "aspup")]
#[doc(alias = "aspupack")]
#[doc(alias = "aspactive")]
#[doc(alias = "aspactiveack")]
#[doc(alias = "beat")]
#[doc(alias = "beatack")]
#[doc(alias = "data")]
#[doc(alias = "routingctx")]
#[doc(alias = "opc")]
#[doc(alias = "dpc")]
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct M3uaSpec {
    /// Emit ASPSM `ASP Up` (`Class = 3`, `Type = 1`, zero-argument default).
    pub is_asp_up: bool,
    /// Emit ASPSM `ASP Up Ack` (`Class = 3`, `Type = 4`).
    pub is_asp_up_ack: bool,
    /// Emit ASPTM `ASP Active` (`Class = 4`, `Type = 1`).
    pub is_asp_active: bool,
    /// Emit ASPTM `ASP Active Ack` (`Class = 4`, `Type = 3`).
    pub is_asp_active_ack: bool,
    /// Emit ASPSM `Heartbeat` (`Class = 3`, `Type = 3`).
    pub is_beat: bool,
    /// Emit ASPSM `Heartbeat Ack` (`Class = 3`, `Type = 6`).
    pub is_beat_ack: bool,
    /// Emit Transfer `Payload Data` (`Class = 1`, `Type = 1`) carrying MTP3 routing labels.
    pub is_data: bool,
    /// Optional 32-bit Routing Context parameter (`0x0006`) identifying an application server.
    pub routing_ctx: Option<u32>,
    /// Optional 32-bit Originating Point Code inside the `Protocol Data` (`0x0210`) TLV.
    pub opc: Option<u32>,
    /// Optional 32-bit Destination Point Code inside the `Protocol Data` (`0x0210`) TLV.
    pub dpc: Option<u32>,
}
