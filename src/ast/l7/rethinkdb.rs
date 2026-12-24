//! RethinkDB V1_0 Wire Protocol (`rethinkdb`) Abstract Syntax Tree definitions.
//!
//! Standard: RethinkDB Driver Protocol Spec (<https://rethinkdb.com/docs/writing-drivers/>). Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;

/// RethinkDB V1_0 Wire Protocol (`rethinkdb`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RethinkdbSpec<'a> {
    /// V1_0 protocol magic (LE) (`magic`, range/enum: `0x34C2BDC3..=0x34C2BDC3`).
    pub magic: Option<u32>,
    /// JSON protocol version (0) (`protoversion`, range/enum: `0..=0`).
    pub protoversion: Option<u8>,
    /// Authentication method (`authmethod`, range/enum: `SCRAM-SHA-256`).
    pub authmethod: Option<&'a str>,
    /// SCRAM username (`user`, range/enum: `ASCII`).
    pub user: Option<&'a str>,
    /// Query token (for post-handshake frames) (`token`, range/enum: `0..2^64-1`).
    pub token: Option<u64>,
    /// ReQL JSON query override (`queryjson`, range/enum: `JSON`).
    pub queryjson: Option<&'a str>,
}

impl<'a> RethinkdbSpec<'a> {
    /// Applies a single parsed `rethinkdb` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("magic", FieldVal::U64(v)) => {
                self.magic = Some(u32::try_from(*v).map_err(|_| "magic out of range")?);
            }
            ("protoversion", FieldVal::U64(v)) => {
                self.protoversion =
                    Some(u8::try_from(*v).map_err(|_| "protoversion out of range")?);
            }
            ("authmethod", FieldVal::Str(v)) => self.authmethod = Some(*v),
            ("user", FieldVal::Str(v)) => self.user = Some(*v),
            ("token", FieldVal::U64(v)) => self.token = Some(*v),
            ("queryjson", FieldVal::Str(v)) => self.queryjson = Some(*v),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
