//! Apache Ignite Thin Client Protocol (`ignite`) Abstract Syntax Tree definitions.
//!
//! Standard: Apache Ignite Binary Client Protocol (<https://ignite.apache.org/docs/latest/thin-clients/binary-client-protocol>). Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// Apache Ignite Thin Client Protocol (`ignite`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct IgniteSpec<'a> {
    /// Handshake request code (1) (`optype`, range/enum: `1..=1`).
    pub optype: Option<u8>,
    /// Protocol major version (`vermajor`, range/enum: `1..=3`).
    pub vermajor: Option<u16>,
    /// Protocol minor version (`verminor`, range/enum: `0..=20`).
    pub verminor: Option<u16>,
    /// Protocol patch version (`verpatch`, range/enum: `0..=20`).
    pub verpatch: Option<u16>,
    /// Thin client code (2) (`clientcode`, range/enum: `2..=2`).
    pub clientcode: Option<u8>,
    /// Post-handshake opCode (e.g. 1000=CACHE_GET) (`opcode`, range/enum: `0..=65535`).
    pub opcode: Option<u16>,
    /// Request ID (`reqid`, range/enum: `0..2^64-1`).
    pub reqid: Option<u64>,
    /// Optional username (`user`, range/enum: `UTF-8`).
    pub user: Option<&'a str>,
    /// Optional password (`passwd`, range/enum: `UTF-8`).
    pub passwd: Option<&'a str>,
    /// Optional payload body (`body`, range/enum: `0..4096 bytes`).
    pub body: Option<Vec<u8>>,
}

impl<'a> IgniteSpec<'a> {
    /// Applies a single parsed `ignite` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("optype", FieldVal::U64(v)) => {
                self.optype = Some(u8::try_from(*v).map_err(|_| "optype out of range")?);
            }
            ("vermajor", FieldVal::U64(v)) => {
                self.vermajor = Some(u16::try_from(*v).map_err(|_| "vermajor out of range")?);
            }
            ("verminor", FieldVal::U64(v)) => {
                self.verminor = Some(u16::try_from(*v).map_err(|_| "verminor out of range")?);
            }
            ("verpatch", FieldVal::U64(v)) => {
                self.verpatch = Some(u16::try_from(*v).map_err(|_| "verpatch out of range")?);
            }
            ("clientcode", FieldVal::U64(v)) => {
                self.clientcode = Some(u8::try_from(*v).map_err(|_| "clientcode out of range")?);
            }
            ("opcode", FieldVal::U64(v)) => {
                self.opcode = Some(u16::try_from(*v).map_err(|_| "opcode out of range")?);
            }
            ("reqid", FieldVal::U64(v)) => self.reqid = Some(*v),
            ("user", FieldVal::Str(v)) => self.user = Some(*v),
            ("passwd", FieldVal::Str(v)) => self.passwd = Some(*v),
            ("body", FieldVal::Bytes(v)) => self.body = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
