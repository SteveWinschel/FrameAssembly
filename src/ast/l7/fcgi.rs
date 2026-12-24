//! FastCGI Web Server Protocol (`fcgi`) Abstract Syntax Tree definitions.
//!
//! Standard: FastCGI Specification v1.0 (TCP 9000). Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// FastCGI Web Server Protocol (`fcgi`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct FcgiSpec {
    /// FastCGI version (1) (`version`, range/enum: `1..1`).
    pub version: Option<u8>,
    /// 1=BEGIN_REQUEST, 4=PARAMS, 5=STDIN, 6=STDOUT, 3=END_REQUEST (`rectype`, range/enum: `1..11`).
    pub rectype: Option<u8>,
    /// Request ID (`reqid`, range/enum: `0..65535`).
    pub reqid: Option<u16>,
    /// Content byte length (`contentlen`, range/enum: `0..65535`).
    pub contentlen: Option<u16>,
    /// Padding byte length (`paddinglen`, range/enum: `0..255`).
    pub paddinglen: Option<u8>,
    /// Reserved byte (0) (`reserved`, range/enum: `0..255`).
    pub reserved: Option<u8>,
    /// FastCGI record content (`body`, range/enum: `0..1400B`).
    pub body: Option<Vec<u8>>,
}

impl<'a> FcgiSpec {
    /// Applies a single parsed `fcgi` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("version", FieldVal::U64(v)) => {
                self.version = Some(u8::try_from(*v).map_err(|_| "version out of range")?);
            }
            ("rectype", FieldVal::U64(v)) => {
                self.rectype = Some(u8::try_from(*v).map_err(|_| "rectype out of range")?);
            }
            ("reqid", FieldVal::U64(v)) => {
                self.reqid = Some(u16::try_from(*v).map_err(|_| "reqid out of range")?);
            }
            ("contentlen", FieldVal::U64(v)) => {
                self.contentlen = Some(u16::try_from(*v).map_err(|_| "contentlen out of range")?);
            }
            ("paddinglen", FieldVal::U64(v)) => {
                self.paddinglen = Some(u8::try_from(*v).map_err(|_| "paddinglen out of range")?);
            }
            ("reserved", FieldVal::U64(v)) => {
                self.reserved = Some(u8::try_from(*v).map_err(|_| "reserved out of range")?);
            }
            ("body", FieldVal::Bytes(v)) => self.body = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
