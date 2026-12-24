//! Apache ActiveMQ OpenWire (`openwire`) Abstract Syntax Tree definitions.
//!
//! Standard: Apache ActiveMQ OpenWire v12 Wire Format Specification. Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// Apache ActiveMQ OpenWire (`openwire`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct OpenwireSpec<'a> {
    /// OpenWire frame byte length (`length`, range/enum: `1..65535`).
    pub length: Option<u32>,
    /// OpenWire command type ID (1=WIREFORMAT_INFO) (`command`, range/enum: `0..255`).
    pub command: Option<u8>,
    /// WireFormatInfo magic signature (`magic`, range/enum: `8 ASCII bytes`).
    pub magic: Option<&'a str>,
    /// OpenWire protocol version (`version`, range/enum: `1..12`).
    pub version: Option<u32>,
    /// Command sequence identifier (`cmdid`, range/enum: `0..4294967295`).
    pub cmdid: Option<u32>,
    /// Response required flag (`respreq`, range/enum: `true|false`).
    pub respreq: Option<bool>,
    /// Response correlation identifier (`corrid`, range/enum: `0..4294967295`).
    pub corrid: Option<u32>,
    /// Tight encoding negotiation flag (`tight`, range/enum: `true|false`).
    pub tight: Option<bool>,
    /// CacheEnabled negotiation flag (`cache`, range/enum: `true|false`).
    pub cache: Option<bool>,
    /// Serialized command payload (`data`, range/enum: `bytes`).
    pub data: Option<Vec<u8>>,
}

impl<'a> OpenwireSpec<'a> {
    /// Applies a single parsed `openwire` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("length", FieldVal::U64(v)) => {
                self.length = Some(u32::try_from(*v).map_err(|_| "length out of range")?);
            }
            ("command", FieldVal::U64(v)) => {
                self.command = Some(u8::try_from(*v).map_err(|_| "command out of range")?);
            }
            ("magic", FieldVal::Str(v)) => self.magic = Some(*v),
            ("version", FieldVal::U64(v)) => {
                self.version = Some(u32::try_from(*v).map_err(|_| "version out of range")?);
            }
            ("cmdid", FieldVal::U64(v)) => {
                self.cmdid = Some(u32::try_from(*v).map_err(|_| "cmdid out of range")?);
            }
            ("respreq", FieldVal::Bool(v)) => self.respreq = Some(*v),
            ("respreq", FieldVal::Flag) => self.respreq = Some(true),
            ("corrid", FieldVal::U64(v)) => {
                self.corrid = Some(u32::try_from(*v).map_err(|_| "corrid out of range")?);
            }
            ("tight", FieldVal::Bool(v)) => self.tight = Some(*v),
            ("tight", FieldVal::Flag) => self.tight = Some(true),
            ("cache", FieldVal::Bool(v)) => self.cache = Some(*v),
            ("cache", FieldVal::Flag) => self.cache = Some(true),
            ("data", FieldVal::Bytes(v)) => self.data = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
