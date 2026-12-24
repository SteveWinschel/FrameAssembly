//! ISC OMAPI (Object Management API) (`omapi`) Abstract Syntax Tree definitions.
//!
//! Standard: ISC DHCP OMAPI. Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// ISC OMAPI (Object Management API) (`omapi`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct OmapiSpec<'a> {
    /// OMAPI protocol version (default 100) (`version`, range/enum: `1..=65535`).
    pub version: Option<u32>,
    /// OMAPI header length (default 24) (`hdrlen`, range/enum: `0..=65535`).
    pub hdrlen: Option<u32>,
    /// Authentication key ID (for full message frames) (`authid`, range/enum: `0..=4294967295`).
    pub authid: Option<u32>,
    /// Authentication HMAC length (`authlen`, range/enum: `0..=65535`).
    pub authlen: Option<u32>,
    /// OMAPI operation code (`opcode`, range/enum: `open|refresh|update|notify|status|delete|u32`).
    pub opcode: Option<&'a str>,
    /// Object handle (`handle`, range/enum: `0..=4294967295`).
    pub handle: Option<u32>,
    /// Transaction ID (`tid`, range/enum: `0..=4294967295`).
    pub tid: Option<u32>,
    /// Response ID (`rid`, range/enum: `0..=4294967295`).
    pub rid: Option<u32>,
    /// Optional object type/name TLV (`objname`, range/enum: `0..=64 ASCII`).
    pub objname: Option<&'a str>,
    /// Custom trailing message bytes (`data`, range/enum: `0..=512 bytes`).
    pub data: Option<Vec<u8>>,
}

impl<'a> OmapiSpec<'a> {
    /// Applies a single parsed `omapi` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("version", FieldVal::U64(v)) => {
                self.version = Some(u32::try_from(*v).map_err(|_| "version out of range")?)
            }
            ("hdrlen", FieldVal::U64(v)) => {
                self.hdrlen = Some(u32::try_from(*v).map_err(|_| "hdrlen out of range")?)
            }
            ("authid", FieldVal::U64(v)) => {
                self.authid = Some(u32::try_from(*v).map_err(|_| "authid out of range")?)
            }
            ("authlen", FieldVal::U64(v)) => {
                self.authlen = Some(u32::try_from(*v).map_err(|_| "authlen out of range")?)
            }
            ("opcode", FieldVal::Str(v)) => self.opcode = Some(*v),
            ("handle", FieldVal::U64(v)) => {
                self.handle = Some(u32::try_from(*v).map_err(|_| "handle out of range")?)
            }
            ("tid", FieldVal::U64(v)) => {
                self.tid = Some(u32::try_from(*v).map_err(|_| "tid out of range")?)
            }
            ("rid", FieldVal::U64(v)) => {
                self.rid = Some(u32::try_from(*v).map_err(|_| "rid out of range")?)
            }
            ("objname", FieldVal::Str(v)) => self.objname = Some(*v),
            ("data", FieldVal::Bytes(v)) => self.data = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
