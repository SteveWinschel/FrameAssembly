//! Generic UDP Encapsulation (GUE) (`gue`) Abstract Syntax Tree definitions.
//!
//! Standard: draft-ietf-intarea-gue-09 (IANA UDP 6080). Layer: `L3` (`L3Udp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// Generic UDP Encapsulation (GUE) (`gue`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct GueSpec {
    /// GUE variant/version (0) (`version`, range/enum: `0..3`).
    pub version: Option<u8>,
    /// C bit: 1=control message, 0=encapsulated data (`ctrl`, range/enum: `bool`).
    pub ctrl: Option<bool>,
    /// Header extension length in 32-bit words (`hlen`, range/enum: `0..31`).
    pub hlen: Option<u8>,
    /// Next IP protocol (4=IPv4, 41=IPv6) or control type (`protoctype`, range/enum: `0..255`).
    pub protoctype: Option<u8>,
    /// Optional extension flags field (`gueflags`, range/enum: `0..65535`).
    pub gueflags: Option<u16>,
    /// Optional extension header bytes (`extdata`, range/enum: `bytes`).
    pub extdata: Option<Vec<u8>>,
}

impl<'a> GueSpec {
    /// Applies a single parsed `gue` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("version", FieldVal::U64(v)) => {
                self.version = Some(u8::try_from(*v).map_err(|_| "version out of range")?);
            }
            ("ctrl", FieldVal::Bool(v)) => self.ctrl = Some(*v),
            ("ctrl", FieldVal::Flag) => self.ctrl = Some(true),
            ("hlen", FieldVal::U64(v)) => {
                self.hlen = Some(u8::try_from(*v).map_err(|_| "hlen out of range")?);
            }
            ("protoctype", FieldVal::U64(v)) => {
                self.protoctype = Some(u8::try_from(*v).map_err(|_| "protoctype out of range")?);
            }
            ("gueflags", FieldVal::U64(v)) => {
                self.gueflags = Some(u16::try_from(*v).map_err(|_| "gueflags out of range")?);
            }
            ("extdata", FieldVal::Bytes(v)) => self.extdata = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
