//! Dictionary Server Protocol (DICT) (`dictp`) Abstract Syntax Tree definitions.
//!
//! Standard: RFC 2229 (<https://datatracker.ietf.org/doc/html/rfc2229>). Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;

/// Dictionary Server Protocol (DICT) (`dictp`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DictpSpec<'a> {
    /// DICT command verb (`command`, range/enum: `DEFINE|MATCH|SHOW|CLIENT|AUTH|STATUS|HELP|QUIT`).
    pub command: Option<&'a str>,
    /// Dictionary database name ('*' or '!' or db) (`database`, range/enum: `ASCII`).
    pub database: Option<&'a str>,
    /// Lookup word or pattern (`word`, range/enum: `UTF-8`).
    pub word: Option<&'a str>,
    /// MATCH search strategy (`strategy`, range/enum: `exact|prefix|substring|lev|re|.`).
    pub strategy: Option<&'a str>,
    /// CLIENT identification string (`client`, range/enum: `UTF-8`).
    pub client: Option<&'a str>,
    /// Server numeric reply code (e.g. 220, 150, 250) (`status`, range/enum: `0..=599`).
    pub status: Option<u16>,
    /// Definition body text (`definition`, range/enum: `UTF-8`).
    pub definition: Option<&'a str>,
    /// Server reply message text (`msg`, range/enum: `UTF-8`).
    pub msg: Option<&'a str>,
}

impl<'a> DictpSpec<'a> {
    /// Applies a single parsed `dictp` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("command", FieldVal::Str(v)) => self.command = Some(*v),
            ("database", FieldVal::Str(v)) => self.database = Some(*v),
            ("word", FieldVal::Str(v)) => self.word = Some(*v),
            ("strategy", FieldVal::Str(v)) => self.strategy = Some(*v),
            ("client", FieldVal::Str(v)) => self.client = Some(*v),
            ("status", FieldVal::U64(v)) => {
                self.status = Some(u16::try_from(*v).map_err(|_| "status out of range")?);
            }
            ("definition", FieldVal::Str(v)) => self.definition = Some(*v),
            ("msg", FieldVal::Str(v)) => self.msg = Some(*v),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
