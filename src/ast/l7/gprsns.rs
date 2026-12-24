//! GPRS Network Service (`gprsns`) Abstract Syntax Tree definitions.
//!
//! Standard: 3GPP TS 48.016. Layer: `L7` (`L7Udp`).

use crate::ast::field_bag::FieldVal;

/// GPRS Network Service (`gprsns`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct GprsnsSpec {
    /// NS-UNITDATA (0x00) carrying inner BSSGP (`unitdata`, range/enum: `bool`).
    pub unitdata: bool,
    /// NS-RESET (0x02) (`nsreset`, range/enum: `bool`).
    pub nsreset: bool,
    /// NS-RESET-ACK (0x03) (`nsresetack`, range/enum: `bool`).
    pub nsresetack: bool,
    /// NS-BLOCK (0x04) (`nsblock`, range/enum: `bool`).
    pub nsblock: bool,
    /// NS-BLOCK-ACK (0x05) (`nsblockack`, range/enum: `bool`).
    pub nsblockack: bool,
    /// NS-UNBLOCK (0x06) (`nsunblock`, range/enum: `bool`).
    pub nsunblock: bool,
    /// NS-UNBLOCK-ACK (0x07) (`nsunblockack`, range/enum: `bool`).
    pub nsunblockack: bool,
    /// NS-STATUS (0x08) (`nsstatus`, range/enum: `bool`).
    pub nsstatus: bool,
    /// NS-ALIVE (0x0A) (`nsalive`, range/enum: `bool`).
    pub nsalive: bool,
    /// NS-ALIVE-ACK (0x0B) (`nsaliveack`, range/enum: `bool`).
    pub nsaliveack: bool,
    /// NS PDU type octet (`pdutype`, range/enum: `0..255`).
    pub pdutype: Option<u8>,
    /// NS SDU Control bits (`sductrl`, range/enum: `0..255`).
    pub sductrl: Option<u8>,
    /// BSSGP Virtual Connection Identifier (`bvci`, range/enum: `0..65535`).
    pub bvci: Option<u16>,
    /// NS Entity Identifier IE (for RESET/BLOCK) (`nsei`, range/enum: `0..65535`).
    pub nsei: Option<u16>,
    /// Cause IE value (`cause`, range/enum: `0..255`).
    pub cause: Option<u8>,
}

impl<'a> GprsnsSpec {
    /// Applies a single parsed `gprsns` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("unitdata", FieldVal::Flag) => self.unitdata = true,
            ("nsreset", FieldVal::Flag) => self.nsreset = true,
            ("nsresetack", FieldVal::Flag) => self.nsresetack = true,
            ("nsblock", FieldVal::Flag) => self.nsblock = true,
            ("nsblockack", FieldVal::Flag) => self.nsblockack = true,
            ("nsunblock", FieldVal::Flag) => self.nsunblock = true,
            ("nsunblockack", FieldVal::Flag) => self.nsunblockack = true,
            ("nsstatus", FieldVal::Flag) => self.nsstatus = true,
            ("nsalive", FieldVal::Flag) => self.nsalive = true,
            ("nsaliveack", FieldVal::Flag) => self.nsaliveack = true,
            ("pdutype", FieldVal::U64(v)) => {
                self.pdutype = Some(u8::try_from(*v).map_err(|_| "pdutype out of range")?)
            }
            ("sductrl", FieldVal::U64(v)) => {
                self.sductrl = Some(u8::try_from(*v).map_err(|_| "sductrl out of range")?)
            }
            ("bvci", FieldVal::U64(v)) => {
                self.bvci = Some(u16::try_from(*v).map_err(|_| "bvci out of range")?)
            }
            ("nsei", FieldVal::U64(v)) => {
                self.nsei = Some(u16::try_from(*v).map_err(|_| "nsei out of range")?)
            }
            ("cause", FieldVal::U64(v)) => {
                self.cause = Some(u8::try_from(*v).map_err(|_| "cause out of range")?)
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
