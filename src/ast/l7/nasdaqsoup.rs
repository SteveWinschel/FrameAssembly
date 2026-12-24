//! Nasdaq SoupTCP v2.0 (`nasdaqsoup`) Abstract Syntax Tree definitions.
//!
//! Standard: Nasdaq SoupTCP Version 2.0 Specification (LF-terminated ASCII). Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;

/// Nasdaq SoupTCP v2.0 (`nasdaqsoup`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct NasdaqsoupSpec<'a> {
    /// Packet type char (H=ServerHeartbeat, R=ClientHeartbeat, L=Login, A=Accepted, J=Rejected, S=SequencedData, U=UnsequencedData, Z=EndOfSession) (`msgtype`, range/enum: `1 byte`).
    pub msgtype: Option<&'a str>,
    /// Login username (6 chars padded) (`username`, range/enum: `0..6 bytes`).
    pub username: Option<&'a str>,
    /// Login password (10 chars padded) (`password`, range/enum: `0..10 bytes`).
    pub password: Option<&'a str>,
    /// Requested/accepted session ID (`session`, range/enum: `0..10 bytes`).
    pub session: Option<&'a str>,
    /// Sequence number ASCII digits (`seqnum`, range/enum: `0..10 bytes`).
    pub seqnum: Option<&'a str>,
    /// Login reject code ('A'/'S') (`rejectcode`, range/enum: `0..1 bytes`).
    pub rejectcode: Option<&'a str>,
    /// Debug or message payload text (`text`, range/enum: `0..255 bytes`).
    pub text: Option<&'a str>,
}

impl<'a> NasdaqsoupSpec<'a> {
    /// Applies a single parsed `nasdaqsoup` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("msgtype", FieldVal::Str(v)) => self.msgtype = Some(*v),
            ("username", FieldVal::Str(v)) => self.username = Some(*v),
            ("password", FieldVal::Str(v)) => self.password = Some(*v),
            ("session", FieldVal::Str(v)) => self.session = Some(*v),
            ("seqnum", FieldVal::Str(v)) => self.seqnum = Some(*v),
            ("rejectcode", FieldVal::Str(v)) => self.rejectcode = Some(*v),
            ("text", FieldVal::Str(v)) => self.text = Some(*v),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
