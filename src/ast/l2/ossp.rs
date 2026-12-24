//! IEEE 802.3 Organization Specific Slow Protocol (OSSP) (`ossp`) Abstract Syntax Tree definitions.
//!
//! Standard: IEEE 802.3 Annex 57A. Layer: `L2` (`L2MacOnly`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// IEEE 802.3 Organization Specific Slow Protocol (OSSP) (`ossp`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct OsspSpec {
    /// Slow Protocols subtype (0x0A) (`subtype`, range/enum: `10..=10`).
    pub subtype: Option<u8>,
    /// 3-byte Organizationally Unique Identifier (`oui`, range/enum: `3 bytes`).
    pub oui: Option<Vec<u8>>,
    /// Vendor/org-defined subtype byte (`ossubtype`, range/enum: `0..=255`).
    pub ossubtype: Option<u8>,
    /// Organization-specific payload bytes (`data`, range/enum: `0..=1490 bytes`).
    pub data: Option<Vec<u8>>,
    /// Minimum Ethernet padding bytes (`padlen`, range/enum: `0..=46`).
    pub padlen: Option<u8>,
    /// Use ITU-T ESMC OUI 00:19:A7 preset (`esmcflag`, range/enum: `true|false`).
    pub esmcflag: Option<bool>,
    /// Optional SyncE/ESMC SSM quality level nibble (`ql`, range/enum: `0..=15`).
    pub ql: Option<u8>,
    /// Optional ESMC event flag (`eventflag`, range/enum: `true|false`).
    pub eventflag: Option<bool>,
    /// Optional ESMC version nibble (`version`, range/enum: `0..=15`).
    pub version: Option<u8>,
    /// Optional trailing TLV bytes (`tlvdata`, range/enum: `0..=128 bytes`).
    pub tlvdata: Option<Vec<u8>>,
}

impl<'a> OsspSpec {
    /// Applies a single parsed `ossp` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("subtype", FieldVal::U64(v)) => {
                self.subtype = Some(u8::try_from(*v).map_err(|_| "subtype out of range")?)
            }
            ("oui", FieldVal::Bytes(v)) => self.oui = Some(v.clone()),
            ("ossubtype", FieldVal::U64(v)) => {
                self.ossubtype = Some(u8::try_from(*v).map_err(|_| "ossubtype out of range")?)
            }
            ("data", FieldVal::Bytes(v)) => self.data = Some(v.clone()),
            ("padlen", FieldVal::U64(v)) => {
                self.padlen = Some(u8::try_from(*v).map_err(|_| "padlen out of range")?)
            }
            ("esmcflag", FieldVal::Bool(v)) => self.esmcflag = Some(*v),
            ("esmcflag", FieldVal::Flag) => self.esmcflag = Some(true),
            ("ql", FieldVal::U64(v)) => {
                self.ql = Some(u8::try_from(*v).map_err(|_| "ql out of range")?)
            }
            ("eventflag", FieldVal::Bool(v)) => self.eventflag = Some(*v),
            ("eventflag", FieldVal::Flag) => self.eventflag = Some(true),
            ("version", FieldVal::U64(v)) => {
                self.version = Some(u8::try_from(*v).map_err(|_| "version out of range")?)
            }
            ("tlvdata", FieldVal::Bytes(v)) => self.tlvdata = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
