//! Simple Network Paging Protocol v3 (SNPP) (`snpp`) Abstract Syntax Tree definitions.
//!
//! Standard: RFC 1861 (<https://datatracker.ietf.org/doc/html/rfc1861>). Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;

/// Simple Network Paging Protocol v3 (SNPP) (`snpp`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SnppSpec<'a> {
    /// SNPP command verb (`command`, range/enum: `PAGE|MESS|DATA|SEND|RESET|HOLD|LEVEL|ALERT|COVER|QUIT`).
    pub command: Option<&'a str>,
    /// Recipient pager ID (`pagerid`, range/enum: `0..128 bytes`).
    pub pagerid: Option<&'a str>,
    /// Page text payload (`message`, range/enum: `0..1024 bytes`).
    pub message: Option<&'a str>,
    /// Deferred delivery timestamp (`holduntil`, range/enum: `YYMMDDHHMMSS`).
    pub holduntil: Option<&'a str>,
    /// Coverage area code (`covcode`, range/enum: `0..=9999`).
    pub covcode: Option<u16>,
    /// Service level code (`level`, range/enum: `0..=11`).
    pub level: Option<u8>,
    /// Override pager alert mode (`alert`, range/enum: `true|false`).
    pub alert: Option<bool>,
    /// 3-digit SNPP reply code (`status`, range/enum: `0..=999`).
    pub status: Option<u16>,
    /// Server reply text (`reply`, range/enum: `0..512 bytes`).
    pub reply: Option<&'a str>,
}

impl<'a> SnppSpec<'a> {
    /// Applies a single parsed `snpp` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("command", FieldVal::Str(v)) => self.command = Some(*v),
            ("pagerid", FieldVal::Str(v)) => self.pagerid = Some(*v),
            ("message", FieldVal::Str(v)) => self.message = Some(*v),
            ("holduntil", FieldVal::Str(v)) => self.holduntil = Some(*v),
            ("covcode", FieldVal::U64(v)) => {
                self.covcode = Some(u16::try_from(*v).map_err(|_| "covcode out of range")?);
            }
            ("level", FieldVal::U64(v)) => {
                self.level = Some(u8::try_from(*v).map_err(|_| "level out of range")?);
            }
            ("alert", FieldVal::Bool(v)) => self.alert = Some(*v),
            ("alert", FieldVal::Flag) => self.alert = Some(true),
            ("status", FieldVal::U64(v)) => {
                self.status = Some(u16::try_from(*v).map_err(|_| "status out of range")?);
            }
            ("reply", FieldVal::Str(v)) => self.reply = Some(*v),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
