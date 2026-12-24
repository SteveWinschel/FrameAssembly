//! MEGACO / H.248 Text Encoding (`megaco`) Abstract Syntax Tree definitions.
//!
//! Standard: RFC 3525 / ITU-T H.248.1. Layer: `L7` (`L7DualTcpUdp`).

use crate::ast::field_bag::FieldVal;

/// MEGACO / H.248 Text Encoding (`megaco`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct MegacoSpec<'a> {
    /// Emit AuditValue command (`auditvalue`, range/enum: `bool`).
    pub auditvalue: bool,
    /// Emit Modify command (`modify`, range/enum: `bool`).
    pub modify: bool,
    /// Emit Add command (`add`, range/enum: `bool`).
    pub add: bool,
    /// Emit Subtract command (`subtract`, range/enum: `bool`).
    pub subtract: bool,
    /// Emit ServiceChange command (`servicechange`, range/enum: `bool`).
    pub servicechange: bool,
    /// Emit Notify command (`notify`, range/enum: `bool`).
    pub notify: bool,
    /// Emit Reply instead of Transaction (`reply`, range/enum: `bool`).
    pub reply: bool,
    /// MEGACO protocol version (`version`, range/enum: `1..3`).
    pub version: Option<u8>,
    /// Media Gateway / MGC identifier (`mid`, range/enum: `ASCII`).
    pub mid: Option<&'a str>,
    /// Transaction ID (`txid`, range/enum: `0..4294967295`).
    pub txid: Option<u32>,
    /// Context ID ('-', '$', '*', or integer) (`ctx`, range/enum: `ASCII`).
    pub ctx: Option<&'a str>,
    /// Termination ID (`termid`, range/enum: `ASCII`).
    pub termid: Option<&'a str>,
    /// LocalControl Mode descriptor (`mode`, range/enum: `sendreceive|sendonly|recvonly|inactive`).
    pub mode: Option<&'a str>,
}

impl<'a> MegacoSpec<'a> {
    /// Applies a single parsed `megaco` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("auditvalue", FieldVal::Flag) => self.auditvalue = true,
            ("modify", FieldVal::Flag) => self.modify = true,
            ("add", FieldVal::Flag) => self.add = true,
            ("subtract", FieldVal::Flag) => self.subtract = true,
            ("servicechange", FieldVal::Flag) => self.servicechange = true,
            ("notify", FieldVal::Flag) => self.notify = true,
            ("reply", FieldVal::Flag) => self.reply = true,
            ("version", FieldVal::U64(v)) => {
                self.version = Some(u8::try_from(*v).map_err(|_| "version out of range")?)
            }
            ("mid", FieldVal::Str(v)) => self.mid = Some(*v),
            ("txid", FieldVal::U64(v)) => {
                self.txid = Some(u32::try_from(*v).map_err(|_| "txid out of range")?)
            }
            ("ctx", FieldVal::Str(v)) => self.ctx = Some(*v),
            ("termid", FieldVal::Str(v)) => self.termid = Some(*v),
            ("mode", FieldVal::Str(v)) => self.mode = Some(*v),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
