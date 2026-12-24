//! distcc Distributed Compiler Protocol (`distcc`) Abstract Syntax Tree definitions.
//!
//! Standard: distcc Wire Protocol v1-v3 (IANA TCP 3632). Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// distcc Distributed Compiler Protocol (`distcc`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DistccSpec<'a> {
    /// DIST protocol version (1=plain, 2=lzo, 3=pump) (`distver`, range/enum: `1..=3`).
    pub distver: Option<u32>,
    /// CDIR compilation directory token (`cdir`, range/enum: `0..255 ASCII chars`).
    pub cdir: Option<&'a str>,
    /// ARGC argument count (auto-matched if omitted) (`argc`, range/enum: `0..=64`).
    pub argc: Option<u32>,
    /// Primary ARGV(0) compiler command (`argv`, range/enum: `0..255 ASCII chars`).
    pub argv: Option<&'a str>,
    /// Optional second ARGV token (e.g., -c) (`arg1`, range/enum: `0..255 ASCII chars`).
    pub arg1: Option<&'a str>,
    /// Optional third ARGV token (`arg2`, range/enum: `0..255 ASCII chars`).
    pub arg2: Option<&'a str>,
    /// DOTI preprocessed source payload (`doti`, range/enum: `0..4096 bytes`).
    pub doti: Option<&'a str>,
    /// Emit DONE/STAT/SERR/SOUT/DOTO server response (`response`, range/enum: `true|false`).
    pub response: Option<bool>,
    /// STAT wait status integer (response) (`status`, range/enum: `0..=65535`).
    pub status: Option<u32>,
    /// SERR compiler stderr output (response) (`serr`, range/enum: `0..1024 ASCII chars`).
    pub serr: Option<&'a str>,
    /// SOUT compiler stdout output (response) (`sout`, range/enum: `0..1024 ASCII chars`).
    pub sout: Option<&'a str>,
    /// DOTO compiled object bytes (response) (`doto`, range/enum: `0..2048 bytes hex`).
    pub doto: Option<Vec<u8>>,
}

impl<'a> DistccSpec<'a> {
    /// Applies a single parsed `distcc` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("distver", FieldVal::U64(v)) => {
                self.distver = Some(u32::try_from(*v).map_err(|_| "distver out of range")?)
            }
            ("cdir", FieldVal::Str(v)) => self.cdir = Some(*v),
            ("argc", FieldVal::U64(v)) => {
                self.argc = Some(u32::try_from(*v).map_err(|_| "argc out of range")?)
            }
            ("argv", FieldVal::Str(v)) => self.argv = Some(*v),
            ("arg1", FieldVal::Str(v)) => self.arg1 = Some(*v),
            ("arg2", FieldVal::Str(v)) => self.arg2 = Some(*v),
            ("doti", FieldVal::Str(v)) => self.doti = Some(*v),
            ("response", FieldVal::Bool(v)) => self.response = Some(*v),
            ("response", FieldVal::Flag) => self.response = Some(true),
            ("status", FieldVal::U64(v)) => {
                self.status = Some(u32::try_from(*v).map_err(|_| "status out of range")?)
            }
            ("serr", FieldVal::Str(v)) => self.serr = Some(*v),
            ("sout", FieldVal::Str(v)) => self.sout = Some(*v),
            ("doto", FieldVal::Bytes(v)) => self.doto = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
