//! Common Open Policy Service (`cops`) Abstract Syntax Tree definitions.
//!
//! Standard: RFC 2748. Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;

/// Common Open Policy Service (`cops`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CopsSpec {
    /// Op Code 9 (Keep-Alive) (`ka`, range/enum: `bool`).
    pub ka: bool,
    /// Op Code 1 (Request) (`req`, range/enum: `bool`).
    pub req: bool,
    /// Op Code 2 (Decision) (`dec`, range/enum: `bool`).
    pub dec: bool,
    /// Op Code 3 (Report State) (`rpt`, range/enum: `bool`).
    pub rpt: bool,
    /// Op Code 4 (Delete Request State) (`drq`, range/enum: `bool`).
    pub drq: bool,
    /// Op Code 5 (Synchronize State Req) (`ssq`, range/enum: `bool`).
    pub ssq: bool,
    /// Op Code 6 (Client-Open) (`opn`, range/enum: `bool`).
    pub opn: bool,
    /// Op Code 7 (Client-Accept) (`cat`, range/enum: `bool`).
    pub cat: bool,
    /// Op Code 8 (Client-Close) (`cc`, range/enum: `bool`).
    pub cc: bool,
    /// Op Code 10 (Synchronize Complete) (`ssc`, range/enum: `bool`).
    pub ssc: bool,
    /// 4-bit COPS version (default 1) (`version`, range/enum: `0..15`).
    pub version: Option<u8>,
    /// 4-bit COPS flags (bit 0 = Solicited) (`flags`, range/enum: `0..15`).
    pub flags: Option<u8>,
    /// 8-bit COPS Op Code (`opcode`, range/enum: `1..10`).
    pub opcode: Option<u8>,
    /// 16-bit Client-Type (e.g. 1=RSVP, 2=PR, 0x8008=PacketCable) (`clienttype`, range/enum: `0..65535`).
    pub clienttype: Option<u16>,
}

impl<'a> CopsSpec {
    /// Applies a single parsed `cops` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("ka", FieldVal::Flag) => self.ka = true,
            ("req", FieldVal::Flag) => self.req = true,
            ("dec", FieldVal::Flag) => self.dec = true,
            ("rpt", FieldVal::Flag) => self.rpt = true,
            ("drq", FieldVal::Flag) => self.drq = true,
            ("ssq", FieldVal::Flag) => self.ssq = true,
            ("opn", FieldVal::Flag) => self.opn = true,
            ("cat", FieldVal::Flag) => self.cat = true,
            ("cc", FieldVal::Flag) => self.cc = true,
            ("ssc", FieldVal::Flag) => self.ssc = true,
            ("version", FieldVal::U64(v)) => {
                self.version = Some(u8::try_from(*v).map_err(|_| "version out of range")?)
            }
            ("flags", FieldVal::U64(v)) => {
                self.flags = Some(u8::try_from(*v).map_err(|_| "flags out of range")?)
            }
            ("opcode", FieldVal::U64(v)) => {
                self.opcode = Some(u8::try_from(*v).map_err(|_| "opcode out of range")?)
            }
            ("clienttype", FieldVal::U64(v)) => {
                self.clienttype = Some(u16::try_from(*v).map_err(|_| "clienttype out of range")?)
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
