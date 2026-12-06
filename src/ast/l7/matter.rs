//! Matter Smart Home Protocol (Unencrypted Secure Channel / MRP) Abstract Syntax Tree definitions.
//!
//! This module defines [`MatterSpec`], the AST representation of an unencrypted Matter Core
//! Message Framing and Message Reliability Protocol (MRP) PDU transported over UDP or TCP port
//! `5540`. It models unsecured PASE session establishment (`PBKDFParamRequest`,
//! `PBKDFParamResponse`, `PASE_Pake1`) and MRP standalone acknowledgments (`mrpack`) with
//! little-endian exchange IDs, message counters, source node IDs, and TLV payloads.

/// Matter Smart Home Protocol (Unencrypted Message / MRP) specification.
///
/// Syntax mapping: `matter [pbkdfparamreq | pbkdfparamresp | pasepake1 | mrpack] [exchangeid <u16>] [msgcounter <u32>] [srcnodeid <u64>]`
#[doc(alias = "matter")]
#[doc(alias = "CHIP")]
#[doc(alias = "MRP")]
#[doc(alias = "5540")]
#[doc(alias = "pbkdfparamreq")]
#[doc(alias = "pbkdfparamresp")]
#[doc(alias = "pasepake1")]
#[doc(alias = "mrpack")]
#[doc(alias = "exchangeid")]
#[doc(alias = "msgcounter")]
#[doc(alias = "srcnodeid")]
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct MatterSpec {
    /// Emit Secure Channel `PBKDFParamRequest` (`opcode = 0x20`, zero-arg default).
    pub is_pbkdf_param_req: bool,
    /// Emit Secure Channel `PBKDFParamResponse` (`opcode = 0x21`).
    pub is_pbkdf_param_resp: bool,
    /// Emit Secure Channel `PASE_Pake1` (`opcode = 0x22`).
    pub is_pase_pake1: bool,
    /// Emit MRP Standalone Acknowledgment (`opcode = 0x10`).
    pub is_mrp_ack: bool,
    /// Optional 16-bit little-endian MRP `exchange_id` (default `1`).
    pub exchange_id: Option<u16>,
    /// Optional 32-bit little-endian `message_counter` (default `1`).
    pub msg_counter: Option<u32>,
    /// Optional 64-bit little-endian `source_node_id` (`srcnodeid <u64>`).
    pub src_node_id: Option<u64>,
}
