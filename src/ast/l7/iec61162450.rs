//! IEC 61162-450 Maritime Lightweight Ethernet (LWE) (`iec61162450`) Abstract Syntax Tree definitions.
//!
//! Standard: IEC 61162-450:2018 (<https://webstore.iec.ch/publication/31861>). Layer: `L7` (`L7Udp`).

use crate::ast::field_bag::FieldVal;

/// IEC 61162-450 Maritime Lightweight Ethernet (LWE) (`iec61162450`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Iec61162450Spec<'a> {
    /// 6-byte magic token incl. NUL (`token`, range/enum: `UdPbC`).
    pub token: Option<&'a str>,
    /// TAG block source talker/device ID (s:) (`srctag`, range/enum: `ASCII`).
    pub srctag: Option<&'a str>,
    /// TAG block destination ID (d:) (`dsttag`, range/enum: `ASCII`).
    pub dsttag: Option<&'a str>,
    /// TAG block line count (n:) (`lineno`, range/enum: `0..2^32-1`).
    pub lineno: Option<u32>,
    /// TAG block grouping parameter (g:) (`grpcount`, range/enum: `ASCII`).
    pub grpcount: Option<&'a str>,
    /// NMEA 0183 sentence body (`sentence`, range/enum: `ASCII`).
    pub sentence: Option<&'a str>,
}

impl<'a> Iec61162450Spec<'a> {
    /// Applies a single parsed `iec61162450` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("token", FieldVal::Str(v)) => self.token = Some(*v),
            ("srctag", FieldVal::Str(v)) => self.srctag = Some(*v),
            ("dsttag", FieldVal::Str(v)) => self.dsttag = Some(*v),
            ("lineno", FieldVal::U64(v)) => {
                self.lineno = Some(u32::try_from(*v).map_err(|_| "lineno out of range")?);
            }
            ("grpcount", FieldVal::Str(v)) => self.grpcount = Some(*v),
            ("sentence", FieldVal::Str(v)) => self.sentence = Some(*v),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
