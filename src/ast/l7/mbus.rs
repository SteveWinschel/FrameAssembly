//! Wired M-Bus (EN 13757-2/-3) over TCP (`mbus`) Abstract Syntax Tree definitions.
//!
//! Standard: EN 13757-2 / M-Bus Doc (<https://m-bus.com/documentation>). Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// Wired M-Bus (EN 13757-2/-3) over TCP (`mbus`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct MbusSpec<'a> {
    /// M-Bus frame kind (0x10/0x68/0xE5) (`frametype`, range/enum: `short|long|single`).
    pub frametype: Option<&'a str>,
    /// C-field control byte (0x08=RSP_UD) (`ctrl`, range/enum: `0..=255`).
    pub ctrl: Option<u8>,
    /// Primary meter address (`addr`, range/enum: `0..=255`).
    pub addr: Option<u8>,
    /// Control Information field (0x72=variable data) (`ci`, range/enum: `0..=255`).
    pub ci: Option<u8>,
    /// Meter serial ID (BCD LE) (`ident`, range/enum: `0..2^32-1`).
    pub ident: Option<u32>,
    /// 3-letter EN 13757 manufacturer code (`manuf`, range/enum: `0..=65535`).
    pub manuf: Option<u16>,
    /// Device version byte (`mbusver`, range/enum: `0..=255`).
    pub mbusver: Option<u8>,
    /// Medium code (7=water, 2=electricity, 4=heat) (`devtype`, range/enum: `0..=255`).
    pub devtype: Option<u8>,
    /// Rolling access number (`accessno`, range/enum: `0..=255`).
    pub accessno: Option<u8>,
    /// Device status flags (`status`, range/enum: `0..=255`).
    pub status: Option<u8>,
    /// Variable DIB/VIB data records (`userdata`, range/enum: `0..240 bytes`).
    pub userdata: Option<Vec<u8>>,
    /// Optional 8-bit sum override (`checksum`, range/enum: `0..=255`).
    pub checksum: Option<u8>,
}

impl<'a> MbusSpec<'a> {
    /// Applies a single parsed `mbus` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("frametype", FieldVal::Str(v)) => self.frametype = Some(*v),
            ("ctrl", FieldVal::U64(v)) => {
                self.ctrl = Some(u8::try_from(*v).map_err(|_| "ctrl out of range")?);
            }
            ("addr", FieldVal::U64(v)) => {
                self.addr = Some(u8::try_from(*v).map_err(|_| "addr out of range")?);
            }
            ("ci", FieldVal::U64(v)) => {
                self.ci = Some(u8::try_from(*v).map_err(|_| "ci out of range")?);
            }
            ("ident", FieldVal::U64(v)) => {
                self.ident = Some(u32::try_from(*v).map_err(|_| "ident out of range")?);
            }
            ("manuf", FieldVal::U64(v)) => {
                self.manuf = Some(u16::try_from(*v).map_err(|_| "manuf out of range")?);
            }
            ("mbusver", FieldVal::U64(v)) => {
                self.mbusver = Some(u8::try_from(*v).map_err(|_| "mbusver out of range")?);
            }
            ("devtype", FieldVal::U64(v)) => {
                self.devtype = Some(u8::try_from(*v).map_err(|_| "devtype out of range")?);
            }
            ("accessno", FieldVal::U64(v)) => {
                self.accessno = Some(u8::try_from(*v).map_err(|_| "accessno out of range")?);
            }
            ("status", FieldVal::U64(v)) => {
                self.status = Some(u8::try_from(*v).map_err(|_| "status out of range")?);
            }
            ("userdata", FieldVal::Bytes(v)) => self.userdata = Some(v.clone()),
            ("checksum", FieldVal::U64(v)) => {
                self.checksum = Some(u8::try_from(*v).map_err(|_| "checksum out of range")?);
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
