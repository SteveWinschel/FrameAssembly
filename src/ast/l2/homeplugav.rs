//! HomePlug AV / IEEE 1901 Powerline MME (`homeplugav`) Abstract Syntax Tree definitions.
//!
//! Standard: HomePlug AV 1.1 / IEEE 1901-2010. Layer: `L2` (`L2MacOnly`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// HomePlug AV / IEEE 1901 Powerline MME (`homeplugav`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct HomeplugavSpec {
    /// Management Message Version (0=1.0, 1=1.1/GreenPHY) (`mmv`, range/enum: `0..255`).
    pub mmv: Option<u8>,
    /// 16-bit LE Management Message Type (`mmtype`, range/enum: `0..65535`).
    pub mmtype: Option<u16>,
    /// Fragmentation Management Information (`fmi`, range/enum: `0..65535`).
    pub fmi: Option<u16>,
    /// Number of fragments (`nfmi`, range/enum: `0..15`).
    pub nfmi: Option<u8>,
    /// Fragment number (`fnmi`, range/enum: `0..15`).
    pub fnmi: Option<u8>,
    /// Fragmentation message sequence number (`fmsn`, range/enum: `0..255`).
    pub fmsn: Option<u8>,
    /// Vendor OUI (00:B0:52 = Qualcomm/Atheros) (`oui`, range/enum: `3 bytes`).
    pub oui: Option<Vec<u8>>,
    /// MMTYPE category (0=CC, 1=CP, 2=CM, 3=VS) (`category`, range/enum: `0..3`).
    pub category: Option<u8>,
    /// Message kind (0=Req, 1=Cnf, 2=Ind, 3=Rsp) (`msgdir`, range/enum: `0..3`).
    pub msgdir: Option<u8>,
    /// Shorthand for VS_SW_VER.REQ (0xA000) (`swver`, range/enum: `bool`).
    pub swver: Option<bool>,
    /// Shorthand for CM_NW_INFO.REQ (`nwinfo`, range/enum: `bool`).
    pub nwinfo: Option<bool>,
    /// Device capability byte (`devcap`, range/enum: `0..255`).
    pub devcap: Option<u8>,
}

impl<'a> HomeplugavSpec {
    /// Applies a single parsed `homeplugav` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("mmv", FieldVal::U64(v)) => {
                self.mmv = Some(u8::try_from(*v).map_err(|_| "mmv out of range")?)
            }
            ("mmtype", FieldVal::U64(v)) => {
                self.mmtype = Some(u16::try_from(*v).map_err(|_| "mmtype out of range")?)
            }
            ("fmi", FieldVal::U64(v)) => {
                self.fmi = Some(u16::try_from(*v).map_err(|_| "fmi out of range")?)
            }
            ("nfmi", FieldVal::U64(v)) => {
                self.nfmi = Some(u8::try_from(*v).map_err(|_| "nfmi out of range")?)
            }
            ("fnmi", FieldVal::U64(v)) => {
                self.fnmi = Some(u8::try_from(*v).map_err(|_| "fnmi out of range")?)
            }
            ("fmsn", FieldVal::U64(v)) => {
                self.fmsn = Some(u8::try_from(*v).map_err(|_| "fmsn out of range")?)
            }
            ("oui", FieldVal::Bytes(v)) => self.oui = Some(v.clone()),
            ("category", FieldVal::U64(v)) => {
                self.category = Some(u8::try_from(*v).map_err(|_| "category out of range")?)
            }
            ("msgdir", FieldVal::U64(v)) => {
                self.msgdir = Some(u8::try_from(*v).map_err(|_| "msgdir out of range")?)
            }
            ("swver", FieldVal::Bool(v)) => self.swver = Some(*v),
            ("swver", FieldVal::Flag) => self.swver = Some(true),
            ("nwinfo", FieldVal::Bool(v)) => self.nwinfo = Some(*v),
            ("nwinfo", FieldVal::Flag) => self.nwinfo = Some(true),
            ("devcap", FieldVal::U64(v)) => {
                self.devcap = Some(u8::try_from(*v).map_err(|_| "devcap out of range")?)
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
