//! Aerospike Wire Protocol (`aerospike`) Abstract Syntax Tree definitions.
//!
//! Standard: Aerospike Wire Protocol Docs (<https://github.com/aerospike/aerospike-server>). Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// Aerospike Wire Protocol (`aerospike`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct AerospikeSpec<'a> {
    /// as_proto version (2) (`asver`, range/enum: `2..=2`).
    pub asver: Option<u8>,
    /// 1=INFO, 2=ADMIN, 3=MESSAGE, 4=COMPRESSED (`astype`, range/enum: `1..=4`).
    pub astype: Option<u8>,
    /// Info command string (when astype=1) (`info`, range/enum: `ASCII`).
    pub info: Option<&'a str>,
    /// AS_MSG header size (when astype=3) (`hdrsz`, range/enum: `22..=22`).
    pub hdrsz: Option<u8>,
    /// Message info1 bitfield (`info1`, range/enum: `0..=255`).
    pub info1: Option<u8>,
    /// Message info2 bitfield (`info2`, range/enum: `0..=255`).
    pub info2: Option<u8>,
    /// Response result code (`resultcode`, range/enum: `0..=255`).
    pub resultcode: Option<u8>,
    /// Aerospike namespace (`namespace`, range/enum: `0..31 bytes`).
    pub namespace: Option<&'a str>,
    /// Raw AS_MSG body (`body`, range/enum: `0..4096 bytes`).
    pub body: Option<Vec<u8>>,
}

impl<'a> AerospikeSpec<'a> {
    /// Applies a single parsed `aerospike` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("asver", FieldVal::U64(v)) => {
                self.asver = Some(u8::try_from(*v).map_err(|_| "asver out of range")?);
            }
            ("astype", FieldVal::U64(v)) => {
                self.astype = Some(u8::try_from(*v).map_err(|_| "astype out of range")?);
            }
            ("info", FieldVal::Str(v)) => self.info = Some(*v),
            ("hdrsz", FieldVal::U64(v)) => {
                self.hdrsz = Some(u8::try_from(*v).map_err(|_| "hdrsz out of range")?);
            }
            ("info1", FieldVal::U64(v)) => {
                self.info1 = Some(u8::try_from(*v).map_err(|_| "info1 out of range")?);
            }
            ("info2", FieldVal::U64(v)) => {
                self.info2 = Some(u8::try_from(*v).map_err(|_| "info2 out of range")?);
            }
            ("resultcode", FieldVal::U64(v)) => {
                self.resultcode = Some(u8::try_from(*v).map_err(|_| "resultcode out of range")?);
            }
            ("namespace", FieldVal::Str(v)) => self.namespace = Some(*v),
            ("body", FieldVal::Bytes(v)) => self.body = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
