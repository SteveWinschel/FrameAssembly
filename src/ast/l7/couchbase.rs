//! Couchbase Binary Protocol (Memcached Extended) (`couchbase`) Abstract Syntax Tree definitions.
//!
//! Standard: Couchbase Server Data Service Binary Protocol (TCP 11210). Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// Couchbase Binary Protocol (Memcached Extended) (`couchbase`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CouchbaseSpec<'a> {
    /// Binary frame magic (0x80 request, 0x81 response, 0x08/0x18 flexible framing) (`magic`, range/enum: `0x80|0x81|0x08|0x18`).
    pub magic: Option<u8>,
    /// Couchbase/Memcached opcode (0x00 GET, 0x01 SET, 0x1f HELO, 0x20 SASL_LIST, 0x21 SASL_AUTH, 0x89 SELECT_BUCKET) (`opcode`, range/enum: `0x00..0xff`).
    pub opcode: Option<u8>,
    /// Document/bucket key bytes (`keyname`, range/enum: `utf8`).
    pub keyname: Option<&'a str>,
    /// Document value payload bytes (`valuebytes`, range/enum: `bytes`).
    pub valuebytes: Option<Vec<u8>>,
    /// Opcode-specific extras field bytes (`extrashex`, range/enum: `bytes`).
    pub extrashex: Option<Vec<u8>>,
    /// Datatype bitmask (0x01 JSON, 0x02 Snappy, 0x04 XATTR) (`datatype`, range/enum: `0..255`).
    pub datatype: Option<u8>,
    /// Target vBucket ID (request bytes 6..8) (`vbucket`, range/enum: `0..1023`).
    pub vbucket: Option<u16>,
    /// Response status code (bytes 6..8) (`statuscode`, range/enum: `0..65535`).
    pub statuscode: Option<u16>,
    /// Client correlation opaque token (`opaque`, range/enum: `0..4294967295`).
    pub opaque: Option<u32>,
    /// 64-bit Compare-And-Swap version token (`cas`, range/enum: `0..18446744073709551615`).
    pub cas: Option<u64>,
    /// SET/ADD/REPLACE TTL in extras (`expiration`, range/enum: `0..4294967295`).
    pub expiration: Option<u32>,
    /// SET/ADD/REPLACE document flags in extras (`docflags`, range/enum: `0..4294967295`).
    pub docflags: Option<u32>,
    /// Explicit override for header key length (`keylen`, range/enum: `0..65535`).
    pub keylen: Option<u16>,
    /// Explicit override for header total body length (`bodylen`, range/enum: `0..4294967295`).
    pub bodylen: Option<u32>,
    /// Shortcut for SELECT_BUCKET (opcode 0x89) (`selectbucket`, range/enum: `bool`).
    pub selectbucket: bool,
}

impl<'a> CouchbaseSpec<'a> {
    /// Applies a single parsed `couchbase` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("magic", FieldVal::U64(v)) => {
                self.magic = Some(u8::try_from(*v).map_err(|_| "magic out of range")?)
            }
            ("opcode", FieldVal::U64(v)) => {
                self.opcode = Some(u8::try_from(*v).map_err(|_| "opcode out of range")?)
            }
            ("keyname", FieldVal::Str(v)) => self.keyname = Some(*v),
            ("valuebytes", FieldVal::Bytes(v)) => self.valuebytes = Some(v.clone()),
            ("extrashex", FieldVal::Bytes(v)) => self.extrashex = Some(v.clone()),
            ("datatype", FieldVal::U64(v)) => {
                self.datatype = Some(u8::try_from(*v).map_err(|_| "datatype out of range")?)
            }
            ("vbucket", FieldVal::U64(v)) => {
                self.vbucket = Some(u16::try_from(*v).map_err(|_| "vbucket out of range")?)
            }
            ("statuscode", FieldVal::U64(v)) => {
                self.statuscode = Some(u16::try_from(*v).map_err(|_| "statuscode out of range")?)
            }
            ("opaque", FieldVal::U64(v)) => {
                self.opaque = Some(u32::try_from(*v).map_err(|_| "opaque out of range")?)
            }
            ("cas", FieldVal::U64(v)) => self.cas = Some(*v),
            ("expiration", FieldVal::U64(v)) => {
                self.expiration = Some(u32::try_from(*v).map_err(|_| "expiration out of range")?)
            }
            ("docflags", FieldVal::U64(v)) => {
                self.docflags = Some(u32::try_from(*v).map_err(|_| "docflags out of range")?)
            }
            ("keylen", FieldVal::U64(v)) => {
                self.keylen = Some(u16::try_from(*v).map_err(|_| "keylen out of range")?)
            }
            ("bodylen", FieldVal::U64(v)) => {
                self.bodylen = Some(u32::try_from(*v).map_err(|_| "bodylen out of range")?)
            }
            ("selectbucket", FieldVal::Flag) => self.selectbucket = true,
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
