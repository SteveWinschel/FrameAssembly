//! X.25 over TCP (XOT) (`xot`) Abstract Syntax Tree definitions.
//!
//! Standard: RFC 1613 (IANA TCP 1998). Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// X.25 over TCP (XOT) (`xot`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct XotSpec {
    /// XOT header version (0) (`xotver`, range/enum: `0..0`).
    pub xotver: Option<u16>,
    /// X.25 GFI + logical channel group number (`gfilgn`, range/enum: `0..255`).
    pub gfilgn: Option<u8>,
    /// X.25 logical channel number (`lcn`, range/enum: `0..255`).
    pub lcn: Option<u8>,
    /// Packet Type Identifier (0x0b=CallReq, 0x0f=CallAccept, 0x13=ClearReq, 0x17=ClearConf, 0x1b=ResetReq, 0xfb=RestartReq) (`pti`, range/enum: `0..255`).
    pub pti: Option<u8>,
    /// Clearing/reset/restart cause byte (`cause`, range/enum: `0..255`).
    pub cause: Option<u8>,
    /// Diagnostic code byte (`diag`, range/enum: `0..255`).
    pub diag: Option<u8>,
    /// Shortcut for Call Request (0x0b) (`callreq`, range/enum: `bool`).
    pub callreq: bool,
    /// Shortcut for Clear Request (0x13) (`clearreq`, range/enum: `bool`).
    pub clearreq: bool,
    /// Shortcut for Restart Request (0xfb) (`restartreq`, range/enum: `bool`).
    pub restartreq: bool,
    /// Additional X.25 packet bytes / user data (`x25data`, range/enum: `bytes`).
    pub x25data: Option<Vec<u8>>,
    /// Explicit override for XOT length field (`xotlen`, range/enum: `3..65535`).
    pub xotlen: Option<u16>,
}

impl<'a> XotSpec {
    /// Applies a single parsed `xot` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("xotver", FieldVal::U64(v)) => {
                self.xotver = Some(u16::try_from(*v).map_err(|_| "xotver out of range")?)
            }
            ("gfilgn", FieldVal::U64(v)) => {
                self.gfilgn = Some(u8::try_from(*v).map_err(|_| "gfilgn out of range")?)
            }
            ("lcn", FieldVal::U64(v)) => {
                self.lcn = Some(u8::try_from(*v).map_err(|_| "lcn out of range")?)
            }
            ("pti", FieldVal::U64(v)) => {
                self.pti = Some(u8::try_from(*v).map_err(|_| "pti out of range")?)
            }
            ("cause", FieldVal::U64(v)) => {
                self.cause = Some(u8::try_from(*v).map_err(|_| "cause out of range")?)
            }
            ("diag", FieldVal::U64(v)) => {
                self.diag = Some(u8::try_from(*v).map_err(|_| "diag out of range")?)
            }
            ("callreq", FieldVal::Flag) => self.callreq = true,
            ("clearreq", FieldVal::Flag) => self.clearreq = true,
            ("restartreq", FieldVal::Flag) => self.restartreq = true,
            ("x25data", FieldVal::Bytes(v)) => self.x25data = Some(v.clone()),
            ("xotlen", FieldVal::U64(v)) => {
                self.xotlen = Some(u16::try_from(*v).map_err(|_| "xotlen out of range")?)
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
