//! SEL Fast Meter Protocol (`selfm`) Abstract Syntax Tree definitions.
//!
//! Standard: Schweitzer Engineering Laboratories SEL Fast Message Protocol (Wireshark packet-selfm.c). Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// SEL Fast Meter Protocol (`selfm`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SelfmSpec {
    /// SEL message type (0xA546=Fast Message, 0xA5C0=RelayDef) (`msgtype`, range/enum: `0xa500..0xa5ff`).
    pub msgtype: Option<u16>,
    /// Frame byte length (`length`, range/enum: `6..255`).
    pub length: Option<u8>,
    /// Function code (`funccode`, range/enum: `0..255`).
    pub funccode: Option<u8>,
    /// Pad/control byte (`padbyte`, range/enum: `0..255`).
    pub padbyte: Option<u8>,
    /// Frame checksum (`checksum`, range/enum: `0..65535`).
    pub checksum: Option<u16>,
    /// Fast Message payload (`data`, range/enum: `bytes`).
    pub data: Option<Vec<u8>>,
}

impl<'a> SelfmSpec {
    /// Applies a single parsed `selfm` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("msgtype", FieldVal::U64(v)) => {
                self.msgtype = Some(u16::try_from(*v).map_err(|_| "msgtype out of range")?);
            }
            ("length", FieldVal::U64(v)) => {
                self.length = Some(u8::try_from(*v).map_err(|_| "length out of range")?);
            }
            ("funccode", FieldVal::U64(v)) => {
                self.funccode = Some(u8::try_from(*v).map_err(|_| "funccode out of range")?);
            }
            ("padbyte", FieldVal::U64(v)) => {
                self.padbyte = Some(u8::try_from(*v).map_err(|_| "padbyte out of range")?);
            }
            ("checksum", FieldVal::U64(v)) => {
                self.checksum = Some(u16::try_from(*v).map_err(|_| "checksum out of range")?);
            }
            ("data", FieldVal::Bytes(v)) => self.data = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
