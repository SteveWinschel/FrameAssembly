//! JXTA P2P (`jxta`) Abstract Syntax Tree definitions.
//!
//! Standard: Project JXTA 2.0 Protocols Specification (TCP 9701). Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;

/// JXTA P2P (`jxta`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct JxtaSpec<'a> {
    /// Destination peer endpoint address URI (`dstaddr`, range/enum: `1..128 bytes`).
    pub dstaddr: Option<&'a str>,
    /// Public endpoint address URI (`pubaddr`, range/enum: `1..128 bytes`).
    pub pubaddr: Option<&'a str>,
    /// Sender JXTA Peer ID URN (`peerid`, range/enum: `1..128 bytes`).
    pub peerid: Option<&'a str>,
    /// No-propagate flag (1 or 0) (`noprop`, range/enum: `flag`).
    pub noprop: Option<bool>,
    /// Preferred JXTA message framing version (`msgver`, range/enum: `1..16 bytes`).
    pub msgver: Option<&'a str>,
}

impl<'a> JxtaSpec<'a> {
    /// Applies a single parsed `jxta` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("dstaddr", FieldVal::Str(v)) => self.dstaddr = Some(*v),
            ("pubaddr", FieldVal::Str(v)) => self.pubaddr = Some(*v),
            ("peerid", FieldVal::Str(v)) => self.peerid = Some(*v),
            ("noprop", FieldVal::Bool(v)) => self.noprop = Some(*v),
            ("noprop", FieldVal::Flag) => self.noprop = Some(true),
            ("msgver", FieldVal::Str(v)) => self.msgver = Some(*v),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
