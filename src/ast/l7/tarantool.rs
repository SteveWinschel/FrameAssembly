//! Tarantool IPROTO Binary Protocol (`tarantool`) Abstract Syntax Tree definitions.
//!
//! Standard: Tarantool IPROTO Spec (<https://www.tarantool.io/en/doc/latest/reference/internals/iproto/>). Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// Tarantool IPROTO Binary Protocol (`tarantool`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct TarantoolSpec {
    /// IPROTO_REQUEST_TYPE (0x01=SELECT, 0x02=INSERT, 0x40=PING) (`reqtype`, range/enum: `0x01..=0x49`).
    pub reqtype: Option<u8>,
    /// IPROTO_SYNC correlation ID (`sync`, range/enum: `0..2^64-1`).
    pub sync: Option<u64>,
    /// Optional IPROTO_SCHEMA_VERSION (`schemaid`, range/enum: `0..2^32-1`).
    pub schemaid: Option<u32>,
    /// Space ID (`spaceid`, range/enum: `0..2^32-1`).
    pub spaceid: Option<u32>,
    /// Index ID (`indexid`, range/enum: `0..2^32-1`).
    pub indexid: Option<u32>,
    /// SELECT limit (`limit`, range/enum: `0..2^32-1`).
    pub limit: Option<u32>,
    /// SELECT offset (`offset`, range/enum: `0..2^32-1`).
    pub offset: Option<u32>,
    /// Optional MessagePack body map (`body`, range/enum: `0..4096 bytes`).
    pub body: Option<Vec<u8>>,
}

impl<'a> TarantoolSpec {
    /// Applies a single parsed `tarantool` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("reqtype", FieldVal::U64(v)) => {
                self.reqtype = Some(u8::try_from(*v).map_err(|_| "reqtype out of range")?);
            }
            ("sync", FieldVal::U64(v)) => self.sync = Some(*v),
            ("schemaid", FieldVal::U64(v)) => {
                self.schemaid = Some(u32::try_from(*v).map_err(|_| "schemaid out of range")?);
            }
            ("spaceid", FieldVal::U64(v)) => {
                self.spaceid = Some(u32::try_from(*v).map_err(|_| "spaceid out of range")?);
            }
            ("indexid", FieldVal::U64(v)) => {
                self.indexid = Some(u32::try_from(*v).map_err(|_| "indexid out of range")?);
            }
            ("limit", FieldVal::U64(v)) => {
                self.limit = Some(u32::try_from(*v).map_err(|_| "limit out of range")?);
            }
            ("offset", FieldVal::U64(v)) => {
                self.offset = Some(u32::try_from(*v).map_err(|_| "offset out of range")?);
            }
            ("body", FieldVal::Bytes(v)) => self.body = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
