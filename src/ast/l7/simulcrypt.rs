//! DVB SimulCrypt (ETSI TS 103 197) (`simulcrypt`) Abstract Syntax Tree definitions.
//!
//! Standard: ETSI TS 103 197 (DVB SimulCrypt Head-End Architecture & Synchronisation). Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// DVB SimulCrypt (ETSI TS 103 197) (`simulcrypt`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SimulcryptSpec {
    /// SimulCrypt protocol version (`version`, range/enum: `1..5`).
    pub version: Option<u8>,
    /// Message type code (`msgtype`, range/enum: `0..65535`).
    pub msgtype: Option<u16>,
    /// Message body length (`msglen`, range/enum: `0..65535`).
    pub msglen: Option<u16>,
    /// TLV parameter type (`paramtype`, range/enum: `0..65535`).
    pub paramtype: Option<u16>,
    /// TLV parameter length (`paramlen`, range/enum: `0..65535`).
    pub paramlen: Option<u16>,
    /// TLV parameter value (`data`, range/enum: `bytes`).
    pub data: Option<Vec<u8>>,
}

impl<'a> SimulcryptSpec {
    /// Applies a single parsed `simulcrypt` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("version", FieldVal::U64(v)) => {
                self.version = Some(u8::try_from(*v).map_err(|_| "version out of range")?);
            }
            ("msgtype", FieldVal::U64(v)) => {
                self.msgtype = Some(u16::try_from(*v).map_err(|_| "msgtype out of range")?);
            }
            ("msglen", FieldVal::U64(v)) => {
                self.msglen = Some(u16::try_from(*v).map_err(|_| "msglen out of range")?);
            }
            ("paramtype", FieldVal::U64(v)) => {
                self.paramtype = Some(u16::try_from(*v).map_err(|_| "paramtype out of range")?);
            }
            ("paramlen", FieldVal::U64(v)) => {
                self.paramlen = Some(u16::try_from(*v).map_err(|_| "paramlen out of range")?);
            }
            ("data", FieldVal::Bytes(v)) => self.data = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
