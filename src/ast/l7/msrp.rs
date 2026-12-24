//! Message Session Relay Protocol (`msrp`) Abstract Syntax Tree definitions.
//!
//! Standard: RFC 4975. Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;

/// Message Session Relay Protocol (`msrp`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct MsrpSpec<'a> {
    /// Method SEND (`send`, range/enum: `bool`).
    pub send: bool,
    /// Method REPORT (`report`, range/enum: `bool`).
    pub report: bool,
    /// Method AUTH (`auth`, range/enum: `bool`).
    pub auth: bool,
    /// Emit status response (e.g. 200 OK) instead of request (`status`, range/enum: `100..699`).
    pub status: Option<u16>,
    /// Response reason phrase (`reason`, range/enum: `ASCII`).
    pub reason: Option<&'a str>,
    /// Transaction ID in start and end lines (`txid`, range/enum: `ASCII token`).
    pub txid: Option<&'a str>,
    /// To-Path header URI (`topath`, range/enum: `URI`).
    pub topath: Option<&'a str>,
    /// From-Path header URI (`frompath`, range/enum: `URI`).
    pub frompath: Option<&'a str>,
    /// Message-ID header (`msgid`, range/enum: `ASCII`).
    pub msgid: Option<&'a str>,
    /// Content-Type header (`contenttype`, range/enum: `MIME`).
    pub contenttype: Option<&'a str>,
    /// Message body text (`body`, range/enum: `UTF-8`).
    pub body: Option<&'a str>,
    /// End-line continuation flag ($=end, +=more, #=abort) (`contflag`, range/enum: `$|+|#`).
    pub contflag: Option<&'a str>,
}

impl<'a> MsrpSpec<'a> {
    /// Applies a single parsed `msrp` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("send", FieldVal::Flag) => self.send = true,
            ("report", FieldVal::Flag) => self.report = true,
            ("auth", FieldVal::Flag) => self.auth = true,
            ("status", FieldVal::U64(v)) => {
                self.status = Some(u16::try_from(*v).map_err(|_| "status out of range")?)
            }
            ("reason", FieldVal::Str(v)) => self.reason = Some(*v),
            ("txid", FieldVal::Str(v)) => self.txid = Some(*v),
            ("topath", FieldVal::Str(v)) => self.topath = Some(*v),
            ("frompath", FieldVal::Str(v)) => self.frompath = Some(*v),
            ("msgid", FieldVal::Str(v)) => self.msgid = Some(*v),
            ("contenttype", FieldVal::Str(v)) => self.contenttype = Some(*v),
            ("body", FieldVal::Str(v)) => self.body = Some(*v),
            ("contflag", FieldVal::Str(v)) => self.contflag = Some(*v),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
