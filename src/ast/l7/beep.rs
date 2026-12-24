//! Blocks Extensible Exchange Protocol (BEEP) (`beep`) Abstract Syntax Tree definitions.
//!
//! Standard: RFC 3080 (IANA TCP 10288). Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;

/// Blocks Extensible Exchange Protocol (BEEP) (`beep`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct BeepSpec<'a> {
    /// BEEP frame type (`msgtype`, range/enum: `MSG|RPY|ANS|ERR|NUL|SEQ`).
    pub msgtype: Option<&'a str>,
    /// Channel number (`channel`, range/enum: `0..2147483647`).
    pub channel: Option<u32>,
    /// Message number (`msgno`, range/enum: `0..2147483647`).
    pub msgno: Option<u32>,
    /// Continuation indicator (`more`, range/enum: `.|*`).
    pub more: Option<&'a str>,
    /// Frame sequence number (`seqno`, range/enum: `0..4294967295`).
    pub seqno: Option<u32>,
    /// Declared payload size (`size`, range/enum: `0..2147483647`).
    pub size: Option<u32>,
    /// Answer number for ANS frames (`ansno`, range/enum: `0..2147483647`).
    pub ansno: Option<u32>,
    /// Window size for SEQ frames (`windowsize`, range/enum: `0..2147483647`).
    pub windowsize: Option<u32>,
    /// Optional MIME Content-Type header (`mime`, range/enum: `ASCII`).
    pub mime: Option<&'a str>,
    /// Frame body content (`body`, range/enum: `UTF-8`).
    pub body: Option<&'a str>,
}

impl<'a> BeepSpec<'a> {
    /// Applies a single parsed `beep` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("msgtype", FieldVal::Str(v)) => self.msgtype = Some(*v),
            ("channel", FieldVal::U64(v)) => {
                self.channel = Some(u32::try_from(*v).map_err(|_| "channel out of range")?)
            }
            ("msgno", FieldVal::U64(v)) => {
                self.msgno = Some(u32::try_from(*v).map_err(|_| "msgno out of range")?)
            }
            ("more", FieldVal::Str(v)) => self.more = Some(*v),
            ("seqno", FieldVal::U64(v)) => {
                self.seqno = Some(u32::try_from(*v).map_err(|_| "seqno out of range")?)
            }
            ("size", FieldVal::U64(v)) => {
                self.size = Some(u32::try_from(*v).map_err(|_| "size out of range")?)
            }
            ("ansno", FieldVal::U64(v)) => {
                self.ansno = Some(u32::try_from(*v).map_err(|_| "ansno out of range")?)
            }
            ("windowsize", FieldVal::U64(v)) => {
                self.windowsize = Some(u32::try_from(*v).map_err(|_| "windowsize out of range")?)
            }
            ("mime", FieldVal::Str(v)) => self.mime = Some(*v),
            ("body", FieldVal::Str(v)) => self.body = Some(*v),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
