//! Hazelcast Wire Protocol (`hzlcst`) Abstract Syntax Tree definitions.
//!
//! Standard: Hazelcast Binary Wire Protocol Specification (TCP 5701). Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;

/// Hazelcast Wire Protocol (`hzlcst`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct HzlcstSpec<'a> {
    /// Serialized key length (`keylen`, range/enum: `0..65535`).
    pub keylen: Option<u32>,
    /// Serialized value length (`vallen`, range/enum: `0..65535`).
    pub vallen: Option<u32>,
    /// Hazelcast header version (`version`, range/enum: `0..255`).
    pub version: Option<u8>,
    /// Cluster operation opcode (`operation`, range/enum: `0..255`).
    pub operation: Option<u8>,
    /// Partition block ID (`blockid`, range/enum: `0..4294967295`).
    pub blockid: Option<u32>,
    /// Originating thread ID (`threadid`, range/enum: `0..4294967295`).
    pub threadid: Option<u32>,
    /// Header bit flags (`flags`, range/enum: `0..4294967295`).
    pub flags: Option<u32>,
    /// Operation correlation call ID (`callid`, range/enum: `-9223372036854775808..9223372036854775807`).
    pub callid: Option<i64>,
    /// Distributed map or structure name (`mapname`, range/enum: `0..128 bytes`).
    pub mapname: Option<&'a str>,
    /// Response type code (`resptype`, range/enum: `0..255`).
    pub resptype: Option<u8>,
}

impl<'a> HzlcstSpec<'a> {
    /// Applies a single parsed `hzlcst` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("keylen", FieldVal::U64(v)) => {
                self.keylen = Some(u32::try_from(*v).map_err(|_| "keylen out of range")?);
            }
            ("vallen", FieldVal::U64(v)) => {
                self.vallen = Some(u32::try_from(*v).map_err(|_| "vallen out of range")?);
            }
            ("version", FieldVal::U64(v)) => {
                self.version = Some(u8::try_from(*v).map_err(|_| "version out of range")?);
            }
            ("operation", FieldVal::U64(v)) => {
                self.operation = Some(u8::try_from(*v).map_err(|_| "operation out of range")?);
            }
            ("blockid", FieldVal::U64(v)) => {
                self.blockid = Some(u32::try_from(*v).map_err(|_| "blockid out of range")?);
            }
            ("threadid", FieldVal::U64(v)) => {
                self.threadid = Some(u32::try_from(*v).map_err(|_| "threadid out of range")?);
            }
            ("flags", FieldVal::U64(v)) => {
                self.flags = Some(u32::try_from(*v).map_err(|_| "flags out of range")?);
            }
            ("callid", FieldVal::I64(v)) => self.callid = Some(*v),
            ("mapname", FieldVal::Str(v)) => self.mapname = Some(*v),
            ("resptype", FieldVal::U64(v)) => {
                self.resptype = Some(u8::try_from(*v).map_err(|_| "resptype out of range")?);
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
