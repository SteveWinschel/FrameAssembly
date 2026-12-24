//! Tibia MMORPG Protocol (`tibia`) Abstract Syntax Tree definitions.
//!
//! Standard: CipSoft Tibia Login/Game TCP Protocol (TCP 7171-7172). Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// Tibia MMORPG Protocol (`tibia`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct TibiaSpec<'a> {
    /// Login/game command byte (0x01=AccountLogin, 0x0a=GameLogin, 0x14=Logout) (`cmd`, range/enum: `0x01..0xff`).
    pub cmd: Option<u8>,
    /// Client OS identifier (`oscode`, range/enum: `0..65535`).
    pub oscode: Option<u16>,
    /// Client version number (e.g., 860 = 8.60) (`clientver`, range/enum: `700..1400`).
    pub clientver: Option<u16>,
    /// Tibia.dat signature (`datsig`, range/enum: `0..4294967295`).
    pub datsig: Option<u32>,
    /// Tibia.spr signature (`sprsig`, range/enum: `0..4294967295`).
    pub sprsig: Option<u32>,
    /// Tibia.pic signature (`picsig`, range/enum: `0..4294967295`).
    pub picsig: Option<u32>,
    /// Optional Adler-32 wrapper checksum (v8.30+) (`adler32`, range/enum: `0..4294967295`).
    pub adler32: Option<u32>,
    /// Prepend 4-byte LE Adler-32 header (`useadler`, range/enum: `bool`).
    pub useadler: bool,
    /// Account name/number (`account`, range/enum: `utf8`).
    pub account: Option<&'a str>,
    /// Character name (`charname`, range/enum: `utf8`).
    pub charname: Option<&'a str>,
    /// Additional login/game bytes (`bodyhex`, range/enum: `bytes`).
    pub bodyhex: Option<Vec<u8>>,
}

impl<'a> TibiaSpec<'a> {
    /// Applies a single parsed `tibia` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("cmd", FieldVal::U64(v)) => {
                self.cmd = Some(u8::try_from(*v).map_err(|_| "cmd out of range")?)
            }
            ("oscode", FieldVal::U64(v)) => {
                self.oscode = Some(u16::try_from(*v).map_err(|_| "oscode out of range")?)
            }
            ("clientver", FieldVal::U64(v)) => {
                self.clientver = Some(u16::try_from(*v).map_err(|_| "clientver out of range")?)
            }
            ("datsig", FieldVal::U64(v)) => {
                self.datsig = Some(u32::try_from(*v).map_err(|_| "datsig out of range")?)
            }
            ("sprsig", FieldVal::U64(v)) => {
                self.sprsig = Some(u32::try_from(*v).map_err(|_| "sprsig out of range")?)
            }
            ("picsig", FieldVal::U64(v)) => {
                self.picsig = Some(u32::try_from(*v).map_err(|_| "picsig out of range")?)
            }
            ("adler32", FieldVal::U64(v)) => {
                self.adler32 = Some(u32::try_from(*v).map_err(|_| "adler32 out of range")?)
            }
            ("useadler", FieldVal::Flag) => self.useadler = true,
            ("account", FieldVal::Str(v)) => self.account = Some(*v),
            ("charname", FieldVal::Str(v)) => self.charname = Some(*v),
            ("bodyhex", FieldVal::Bytes(v)) => self.bodyhex = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
