//! Firebird SQL Database Remote Protocol (`gdsdb`) Abstract Syntax Tree definitions.
//!
//! Standard: Firebird / InterBase Wire Protocol (TCP 3050). Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// Firebird SQL Database Remote Protocol (`gdsdb`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct GdsdbSpec<'a> {
    /// GDSDB opcode ('1'=Connect, '3'=Accept, '4'=Reject, '21'=Detach, 'gdsdb.opcode'). (`opcode`, range/enum: `0..=104`).
    pub opcode: Option<u32>,
    /// Accepted/offered protocol version ('10'..'17'). (`protocolver`, range/enum: `0..=32`).
    pub protocolver: Option<u32>,
    /// Architecture ID ('4'=Intel 32/64 generic). (`arch`, range/enum: `0..=255`).
    pub arch: Option<u32>,
    /// Accept/connect packet type ('2'=ptype_rpc). (`conntype`, range/enum: `0..=255`).
    pub conntype: Option<u32>,
    /// Database/statement/transaction object handle. (`objhandle`, range/enum: `0..=0xffffffff`).
    pub objhandle: Option<u32>,
    /// Database path string (for 'op_connect'/'op_attach'). (`path`, range/enum: `string`).
    pub path: Option<&'a str>,
    /// Client username (for 'op_attach' DPB). (`username`, range/enum: `string`).
    pub username: Option<&'a str>,
    /// SQL dialect. (`dialect`, range/enum: `1..=3`).
    pub dialect: Option<u32>,
    /// Optional SQL statement text. (`sqltext`, range/enum: `string`).
    pub sqltext: Option<&'a str>,
    /// Additional XDR-encoded parameters. (`body`, range/enum: `bytes`).
    pub body: Option<Vec<u8>>,
}

impl<'a> GdsdbSpec<'a> {
    /// Applies a single parsed `gdsdb` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("opcode", FieldVal::U64(v)) => {
                self.opcode = Some(u32::try_from(*v).map_err(|_| "opcode out of range")?)
            }
            ("protocolver", FieldVal::U64(v)) => {
                self.protocolver = Some(u32::try_from(*v).map_err(|_| "protocolver out of range")?)
            }
            ("arch", FieldVal::U64(v)) => {
                self.arch = Some(u32::try_from(*v).map_err(|_| "arch out of range")?)
            }
            ("conntype", FieldVal::U64(v)) => {
                self.conntype = Some(u32::try_from(*v).map_err(|_| "conntype out of range")?)
            }
            ("objhandle", FieldVal::U64(v)) => {
                self.objhandle = Some(u32::try_from(*v).map_err(|_| "objhandle out of range")?)
            }
            ("path", FieldVal::Str(v)) => self.path = Some(*v),
            ("username", FieldVal::Str(v)) => self.username = Some(*v),
            ("dialect", FieldVal::U64(v)) => {
                self.dialect = Some(u32::try_from(*v).map_err(|_| "dialect out of range")?)
            }
            ("sqltext", FieldVal::Str(v)) => self.sqltext = Some(*v),
            ("body", FieldVal::Bytes(v)) => self.body = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
