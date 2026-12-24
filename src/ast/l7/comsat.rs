//! BSD Comsat / Biff Notification (`comsat`) Abstract Syntax Tree definitions.
//!
//! Standard: BSD 4.2 comsat(8) (<https://man.openbsd.org/comsat.8>). Layer: `L7` (`L7Udp`).

use crate::ast::field_bag::FieldVal;

/// BSD Comsat / Biff Notification (`comsat`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ComsatSpec<'a> {
    /// Target username before '@' (`user`, range/enum: `1..64 bytes`).
    pub user: Option<&'a str>,
    /// Byte offset of new mail in spool file (`offset`, range/enum: `0..2^64-1`).
    pub offset: Option<u64>,
    /// Optional mailbox path after ':' (`mailbox`, range/enum: `0..256 bytes`).
    pub mailbox: Option<&'a str>,
    /// Raw comsat notification line override (`raw`, range/enum: `0..512 bytes`).
    pub raw: Option<&'a str>,
}

impl<'a> ComsatSpec<'a> {
    /// Applies a single parsed `comsat` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("user", FieldVal::Str(v)) => self.user = Some(*v),
            ("offset", FieldVal::U64(v)) => self.offset = Some(*v),
            ("mailbox", FieldVal::Str(v)) => self.mailbox = Some(*v),
            ("raw", FieldVal::Str(v)) => self.raw = Some(*v),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
