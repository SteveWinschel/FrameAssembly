//! Samba Cluster TDB Protocol (`ctdb`) Abstract Syntax Tree definitions.
//!
//! Standard: Samba CTDB Cluster Messaging Protocol (TCP 4379). Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// Samba Cluster TDB Protocol (`ctdb`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CtdbSpec {
    /// CTDB packet byte length (`length`, range/enum: `32..65535`).
    pub length: Option<u32>,
    /// ASCII magic CTDB (0x43544442 LE) (`magic`, range/enum: `0..4294967295`).
    pub magic: Option<u32>,
    /// CTDB protocol version (`version`, range/enum: `1..1`).
    pub version: Option<u32>,
    /// Cluster recovery generation (`generation`, range/enum: `0..4294967295`).
    pub generation: Option<u32>,
    /// CTDB request/reply operation code (`opcode`, range/enum: `0..20`).
    pub opcode: Option<u32>,
    /// Destination cluster PNN (`destnode`, range/enum: `0..4294967295`).
    pub destnode: Option<u32>,
    /// Source cluster PNN (`srcnode`, range/enum: `0..4294967295`).
    pub srcnode: Option<u32>,
    /// Request correlation ID (`reqid`, range/enum: `0..4294967295`).
    pub reqid: Option<u32>,
    /// Immediate migration flag (`immediate`, range/enum: `0..1`).
    pub immediate: Option<u32>,
    /// Target TDB database ID (`dbid`, range/enum: `0..4294967295`).
    pub dbid: Option<u32>,
    /// CTDB operation payload (`body`, range/enum: `0..1400B`).
    pub body: Option<Vec<u8>>,
}

impl<'a> CtdbSpec {
    /// Applies a single parsed `ctdb` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("length", FieldVal::U64(v)) => {
                self.length = Some(u32::try_from(*v).map_err(|_| "length out of range")?);
            }
            ("magic", FieldVal::U64(v)) => {
                self.magic = Some(u32::try_from(*v).map_err(|_| "magic out of range")?);
            }
            ("version", FieldVal::U64(v)) => {
                self.version = Some(u32::try_from(*v).map_err(|_| "version out of range")?);
            }
            ("generation", FieldVal::U64(v)) => {
                self.generation = Some(u32::try_from(*v).map_err(|_| "generation out of range")?);
            }
            ("opcode", FieldVal::U64(v)) => {
                self.opcode = Some(u32::try_from(*v).map_err(|_| "opcode out of range")?);
            }
            ("destnode", FieldVal::U64(v)) => {
                self.destnode = Some(u32::try_from(*v).map_err(|_| "destnode out of range")?);
            }
            ("srcnode", FieldVal::U64(v)) => {
                self.srcnode = Some(u32::try_from(*v).map_err(|_| "srcnode out of range")?);
            }
            ("reqid", FieldVal::U64(v)) => {
                self.reqid = Some(u32::try_from(*v).map_err(|_| "reqid out of range")?);
            }
            ("immediate", FieldVal::U64(v)) => {
                self.immediate = Some(u32::try_from(*v).map_err(|_| "immediate out of range")?);
            }
            ("dbid", FieldVal::U64(v)) => {
                self.dbid = Some(u32::try_from(*v).map_err(|_| "dbid out of range")?);
            }
            ("body", FieldVal::Bytes(v)) => self.body = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
