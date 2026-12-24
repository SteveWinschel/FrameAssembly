//! WiMAX MAC-PHY over Ethernet (NWGI) (`wimaxmacphy`) Abstract Syntax Tree definitions.
//!
//! Standard: WiMAX Forum MAC-PHY Interface (Wireshark packet-wimaxmacphy.c). Layer: `L7` (`L7Udp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// WiMAX MAC-PHY over Ethernet (NWGI) (`wimaxmacphy`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct WimaxmacphySpec {
    /// PHY entity identifier (`entityid`, range/enum: `0..255`).
    pub entityid: Option<u8>,
    /// MAC-PHY message type (`msgtype`, range/enum: `0..255`).
    pub msgtype: Option<u8>,
    /// Primitive payload length (`length`, range/enum: `0..65535`).
    pub length: Option<u16>,
    /// PHY vector/primitive payload (`data`, range/enum: `bytes`).
    pub data: Option<Vec<u8>>,
}

impl<'a> WimaxmacphySpec {
    /// Applies a single parsed `wimaxmacphy` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("entityid", FieldVal::U64(v)) => {
                self.entityid = Some(u8::try_from(*v).map_err(|_| "entityid out of range")?);
            }
            ("msgtype", FieldVal::U64(v)) => {
                self.msgtype = Some(u8::try_from(*v).map_err(|_| "msgtype out of range")?);
            }
            ("length", FieldVal::U64(v)) => {
                self.length = Some(u16::try_from(*v).map_err(|_| "length out of range")?);
            }
            ("data", FieldVal::Bytes(v)) => self.data = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
