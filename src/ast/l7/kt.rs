//! Kyoto Tycoon Binary Protocol (`kt`) Abstract Syntax Tree definitions.
//!
//! Standard: Kyoto Tycoon Binary Wire Protocol. Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;

/// Kyoto Tycoon Binary Protocol (`kt`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct KtSpec<'a> {
    /// Magic 0xB1 (replication) (`replication`, range/enum: `bool`).
    pub replication: bool,
    /// Magic 0xB4 (play_script) (`playscript`, range/enum: `bool`).
    pub playscript: bool,
    /// Magic 0xB8 (set_bulk) (`setbulk`, range/enum: `bool`).
    pub setbulk: bool,
    /// Magic 0xB9 (remove_bulk) (`removebulk`, range/enum: `bool`).
    pub removebulk: bool,
    /// Magic 0xBA (get_bulk) (`getbulk`, range/enum: `bool`).
    pub getbulk: bool,
    /// Binary command magic byte (`magic`, range/enum: `0xB0..0xBF`).
    pub magic: Option<u8>,
    /// 32-bit command flags (`flags`, range/enum: `0..4294967295`).
    pub flags: Option<u32>,
    /// 64-bit replication timestamp (`ts`, range/enum: `0..2^64-1`).
    pub ts: Option<u64>,
    /// Server ID (`sid`, range/enum: `0..4294967295`).
    pub sid: Option<u32>,
    /// Optional KV key (`key`, range/enum: `UTF-8`).
    pub key: Option<&'a str>,
    /// Optional KV value (`value`, range/enum: `UTF-8`).
    pub value: Option<&'a str>,
}

impl<'a> KtSpec<'a> {
    /// Applies a single parsed `kt` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("replication", FieldVal::Flag) => self.replication = true,
            ("playscript", FieldVal::Flag) => self.playscript = true,
            ("setbulk", FieldVal::Flag) => self.setbulk = true,
            ("removebulk", FieldVal::Flag) => self.removebulk = true,
            ("getbulk", FieldVal::Flag) => self.getbulk = true,
            ("magic", FieldVal::U64(v)) => {
                self.magic = Some(u8::try_from(*v).map_err(|_| "magic out of range")?)
            }
            ("flags", FieldVal::U64(v)) => {
                self.flags = Some(u32::try_from(*v).map_err(|_| "flags out of range")?)
            }
            ("ts", FieldVal::U64(v)) => self.ts = Some(*v),
            ("sid", FieldVal::U64(v)) => {
                self.sid = Some(u32::try_from(*v).map_err(|_| "sid out of range")?)
            }
            ("key", FieldVal::Str(v)) => self.key = Some(*v),
            ("value", FieldVal::Str(v)) => self.value = Some(*v),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
