//! PANA (Protocol for Carrying Authentication for Network Access) (`pana`) Abstract Syntax Tree definitions.
//!
//! Standard: RFC 5191 (PANA). Layer: `L7` (`L7Udp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// PANA (Protocol for Carrying Authentication for Network Access) (`pana`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PanaSpec<'a> {
    /// 16-bit PANA flags (0x8000 Request bit) (`flags`, range/enum: `0..=65535`).
    pub flags: Option<u16>,
    /// R-bit (Request vs Answer) (`request`, range/enum: `true|false`).
    pub request: Option<bool>,
    /// S-bit (Start) (`start`, range/enum: `true|false`).
    pub start: Option<bool>,
    /// C-bit (Complete) (`complete`, range/enum: `true|false`).
    pub complete: Option<bool>,
    /// A-bit (Auth) (`auth`, range/enum: `true|false`).
    pub auth: Option<bool>,
    /// P-bit (Ping) (`ping`, range/enum: `true|false`).
    pub ping: Option<bool>,
    /// PANA message type (1=PCI) (`msgtype`, range/enum: `pci|par|pan|ptr|pta|pnr|pna|u16`).
    pub msgtype: Option<&'a str>,
    /// 32-bit PANA session ID (`sessionid`, range/enum: `0..=4294967295`).
    pub sessionid: Option<u32>,
    /// 32-bit sequence number (`seqno`, range/enum: `0..=4294967295`).
    pub seqno: Option<u32>,
    /// Raw trailing AVP bytes (`avps`, range/enum: `0..=1024 bytes`).
    pub avps: Option<Vec<u8>>,
}

impl<'a> PanaSpec<'a> {
    /// Applies a single parsed `pana` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("flags", FieldVal::U64(v)) => {
                self.flags = Some(u16::try_from(*v).map_err(|_| "flags out of range")?)
            }
            ("request", FieldVal::Bool(v)) => self.request = Some(*v),
            ("request", FieldVal::Flag) => self.request = Some(true),
            ("start", FieldVal::Bool(v)) => self.start = Some(*v),
            ("start", FieldVal::Flag) => self.start = Some(true),
            ("complete", FieldVal::Bool(v)) => self.complete = Some(*v),
            ("complete", FieldVal::Flag) => self.complete = Some(true),
            ("auth", FieldVal::Bool(v)) => self.auth = Some(*v),
            ("auth", FieldVal::Flag) => self.auth = Some(true),
            ("ping", FieldVal::Bool(v)) => self.ping = Some(*v),
            ("ping", FieldVal::Flag) => self.ping = Some(true),
            ("msgtype", FieldVal::Str(v)) => self.msgtype = Some(*v),
            ("sessionid", FieldVal::U64(v)) => {
                self.sessionid = Some(u32::try_from(*v).map_err(|_| "sessionid out of range")?)
            }
            ("seqno", FieldVal::U64(v)) => {
                self.seqno = Some(u32::try_from(*v).map_err(|_| "seqno out of range")?)
            }
            ("avps", FieldVal::Bytes(v)) => self.avps = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
