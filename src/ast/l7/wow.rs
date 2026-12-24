//! World of Warcraft Auth Protocol (`wow`) Abstract Syntax Tree definitions.
//!
//! Standard: Blizzard WoW Auth/Grunt TCP 3724 (Wireshark packet-wow.c). Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// World of Warcraft Auth Protocol (`wow`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct WowSpec {
    /// WoW auth command (0x10=REALM_LIST, 0x01=LOGON_PROOF) (`cmd`, range/enum: `0..255`).
    pub cmd: Option<u8>,
    /// REALM_LIST reserved 4-byte field (`unknown`, range/enum: `0..4294967295`).
    pub unknown: Option<u32>,
    /// Command payload (`data`, range/enum: `bytes`).
    pub data: Option<Vec<u8>>,
}

impl<'a> WowSpec {
    /// Applies a single parsed `wow` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("cmd", FieldVal::U64(v)) => {
                self.cmd = Some(u8::try_from(*v).map_err(|_| "cmd out of range")?);
            }
            ("unknown", FieldVal::U64(v)) => {
                self.unknown = Some(u32::try_from(*v).map_err(|_| "unknown out of range")?);
            }
            ("data", FieldVal::Bytes(v)) => self.data = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
