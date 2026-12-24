//! HomePlug 1.0 Powerline MAC Management (`homeplug`) Abstract Syntax Tree definitions.
//!
//! Standard: HomePlug 1.0 Specification. Layer: `L2` (`L2MacOnly`).

use crate::ast::field_bag::FieldVal;

/// HomePlug 1.0 Powerline MAC Management (`homeplug`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct HomeplugSpec {
    /// Number of MME entries (MCTRL low nibble) (`nummme`, range/enum: `0..15`).
    pub nummme: Option<u8>,
    /// Reserved MCTRL high nibble (`mctrlres`, range/enum: `0..15`).
    pub mctrlres: Option<u8>,
    /// MAC Entry Version (`mev`, range/enum: `0..7`).
    pub mev: Option<u8>,
    /// 5-bit MME Type (0=ChanEstReq, 1=ChanEstInd, ...) (`mmtype`, range/enum: `0..31`).
    pub mmtype: Option<u8>,
    /// MAC Entry Length in bytes (`mel`, range/enum: `0..255`).
    pub mel: Option<u8>,
    /// Channel estimation tone count/value (`tone`, range/enum: `0..255`).
    pub tone: Option<u8>,
    /// TX rate parameter (`txrate`, range/enum: `0..255`).
    pub txrate: Option<u8>,
    /// RX rate parameter (`rxrate`, range/enum: `0..255`).
    pub rxrate: Option<u8>,
    /// Network encryption parameter flag (`netflag`, range/enum: `bool`).
    pub netflag: Option<bool>,
    /// Set Network Encryption Key type (`keytype`, range/enum: `0..255`).
    pub keytype: Option<u8>,
    /// Trailing pad bytes to reach Ethernet min size (`padlen`, range/enum: `0..255`).
    pub padlen: Option<u8>,
}

impl<'a> HomeplugSpec {
    /// Applies a single parsed `homeplug` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("nummme", FieldVal::U64(v)) => {
                self.nummme = Some(u8::try_from(*v).map_err(|_| "nummme out of range")?)
            }
            ("mctrlres", FieldVal::U64(v)) => {
                self.mctrlres = Some(u8::try_from(*v).map_err(|_| "mctrlres out of range")?)
            }
            ("mev", FieldVal::U64(v)) => {
                self.mev = Some(u8::try_from(*v).map_err(|_| "mev out of range")?)
            }
            ("mmtype", FieldVal::U64(v)) => {
                self.mmtype = Some(u8::try_from(*v).map_err(|_| "mmtype out of range")?)
            }
            ("mel", FieldVal::U64(v)) => {
                self.mel = Some(u8::try_from(*v).map_err(|_| "mel out of range")?)
            }
            ("tone", FieldVal::U64(v)) => {
                self.tone = Some(u8::try_from(*v).map_err(|_| "tone out of range")?)
            }
            ("txrate", FieldVal::U64(v)) => {
                self.txrate = Some(u8::try_from(*v).map_err(|_| "txrate out of range")?)
            }
            ("rxrate", FieldVal::U64(v)) => {
                self.rxrate = Some(u8::try_from(*v).map_err(|_| "rxrate out of range")?)
            }
            ("netflag", FieldVal::Bool(v)) => self.netflag = Some(*v),
            ("netflag", FieldVal::Flag) => self.netflag = Some(true),
            ("keytype", FieldVal::U64(v)) => {
                self.keytype = Some(u8::try_from(*v).map_err(|_| "keytype out of range")?)
            }
            ("padlen", FieldVal::U64(v)) => {
                self.padlen = Some(u8::try_from(*v).map_err(|_| "padlen out of range")?)
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
