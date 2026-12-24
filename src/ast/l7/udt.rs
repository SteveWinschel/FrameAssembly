//! UDP-based Data Transfer (UDT v4) (`udt`) Abstract Syntax Tree definitions.
//!
//! Standard: UDT Protocol Specification (draft-gg-udt-03). Layer: `L7` (`L7Udp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// UDP-based Data Transfer (UDT v4) (`udt`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct UdtSpec {
    /// Control (1) vs Data (0) packet flag (`iscontrol`, range/enum: `true|false`).
    pub iscontrol: Option<bool>,
    /// Control message type (0=Handshake, 1=Keepalive, 2=ACK, ...) (`type`, range/enum: `0..7`).
    pub r#type: Option<u16>,
    /// Data packet sequence number (`seqno`, range/enum: `0..2147483647`).
    pub seqno: Option<u32>,
    /// Additional control info (`addinfo`, range/enum: `0..4294967295`).
    pub addinfo: Option<u32>,
    /// Message number (`msgno`, range/enum: `0..536870911`).
    pub msgno: Option<u32>,
    /// Microsecond timestamp (`timestamp`, range/enum: `0..4294967295`).
    pub timestamp: Option<u32>,
    /// Destination UDT socket ID (`dstsockid`, range/enum: `0..4294967295`).
    pub dstsockid: Option<u32>,
    /// Control/data payload (`data`, range/enum: `bytes`).
    pub data: Option<Vec<u8>>,
}

impl<'a> UdtSpec {
    /// Applies a single parsed `udt` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("iscontrol", FieldVal::Bool(v)) => self.iscontrol = Some(*v),
            ("iscontrol", FieldVal::Flag) => self.iscontrol = Some(true),
            ("type", FieldVal::U64(v)) => {
                self.r#type = Some(u16::try_from(*v).map_err(|_| "type out of range")?);
            }
            ("seqno", FieldVal::U64(v)) => {
                self.seqno = Some(u32::try_from(*v).map_err(|_| "seqno out of range")?);
            }
            ("addinfo", FieldVal::U64(v)) => {
                self.addinfo = Some(u32::try_from(*v).map_err(|_| "addinfo out of range")?);
            }
            ("msgno", FieldVal::U64(v)) => {
                self.msgno = Some(u32::try_from(*v).map_err(|_| "msgno out of range")?);
            }
            ("timestamp", FieldVal::U64(v)) => {
                self.timestamp = Some(u32::try_from(*v).map_err(|_| "timestamp out of range")?);
            }
            ("dstsockid", FieldVal::U64(v)) => {
                self.dstsockid = Some(u32::try_from(*v).map_err(|_| "dstsockid out of range")?);
            }
            ("data", FieldVal::Bytes(v)) => self.data = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
