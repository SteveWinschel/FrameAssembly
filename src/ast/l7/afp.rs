//! Apple Filing Protocol (AFP over DSI) (`afp`) Abstract Syntax Tree definitions.
//!
//! Standard: Apple Filing Protocol Specification v3.4 (over DSI TCP 548). Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// Apple Filing Protocol (AFP over DSI) (`afp`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct AfpSpec {
    /// AFP command byte (16=FPGetSrvrParms, 18=FPLogin, 20=FPLogout, 24=FPOpenVol, 26=FPOpenFork, 60=FPReadExt) (`afpcmd`, range/enum: `1..=120`).
    pub afpcmd: Option<u8>,
    /// AFP pad byte following command (`afppad`, range/enum: `0..=255`).
    pub afppad: Option<u8>,
    /// Outer DSI flags (0=Request, 1=Reply) (`dsiflags`, range/enum: `0..=1`).
    pub dsiflags: Option<u8>,
    /// Outer DSI command (2=Command, 6=Write) (`dsicmd`, range/enum: `2|6`).
    pub dsicmd: Option<u8>,
    /// Outer DSI request ID (`reqid`, range/enum: `0..=65535`).
    pub reqid: Option<u16>,
    /// Outer DSI error code / write offset (`erroff`, range/enum: `0..=4294967295`).
    pub erroff: Option<u32>,
    /// AFP volume ID (vol operations) (`volid`, range/enum: `0..=65535`).
    pub volid: Option<u16>,
    /// AFP directory ID (`did`, range/enum: `0..=4294967295`).
    pub did: Option<u32>,
    /// AFP open fork reference number (`fork`, range/enum: `0..=65535`).
    pub fork: Option<u16>,
    /// AFP request bitmap (`bitmap`, range/enum: `0..=65535`).
    pub bitmap: Option<u16>,
    /// Optional AFP parameter bytes after command+pad (`bodyhex`, range/enum: `0..1024 bytes hex`).
    pub bodyhex: Option<Vec<u8>>,
    /// Convenience flag setting dsiflags=1 (Reply) (`reply`, range/enum: `true|false`).
    pub reply: Option<bool>,
}

impl<'a> AfpSpec {
    /// Applies a single parsed `afp` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("afpcmd", FieldVal::U64(v)) => {
                self.afpcmd = Some(u8::try_from(*v).map_err(|_| "afpcmd out of range")?)
            }
            ("afppad", FieldVal::U64(v)) => {
                self.afppad = Some(u8::try_from(*v).map_err(|_| "afppad out of range")?)
            }
            ("dsiflags", FieldVal::U64(v)) => {
                self.dsiflags = Some(u8::try_from(*v).map_err(|_| "dsiflags out of range")?)
            }
            ("dsicmd", FieldVal::U64(v)) => {
                self.dsicmd = Some(u8::try_from(*v).map_err(|_| "dsicmd out of range")?)
            }
            ("reqid", FieldVal::U64(v)) => {
                self.reqid = Some(u16::try_from(*v).map_err(|_| "reqid out of range")?)
            }
            ("erroff", FieldVal::U64(v)) => {
                self.erroff = Some(u32::try_from(*v).map_err(|_| "erroff out of range")?)
            }
            ("volid", FieldVal::U64(v)) => {
                self.volid = Some(u16::try_from(*v).map_err(|_| "volid out of range")?)
            }
            ("did", FieldVal::U64(v)) => {
                self.did = Some(u32::try_from(*v).map_err(|_| "did out of range")?)
            }
            ("fork", FieldVal::U64(v)) => {
                self.fork = Some(u16::try_from(*v).map_err(|_| "fork out of range")?)
            }
            ("bitmap", FieldVal::U64(v)) => {
                self.bitmap = Some(u16::try_from(*v).map_err(|_| "bitmap out of range")?)
            }
            ("bodyhex", FieldVal::Bytes(v)) => self.bodyhex = Some(v.clone()),
            ("reply", FieldVal::Bool(v)) => self.reply = Some(*v),
            ("reply", FieldVal::Flag) => self.reply = Some(true),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
