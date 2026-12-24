//! SAP HANA SQL Command Network Protocol (`saphdb`) Abstract Syntax Tree definitions.
//!
//! Standard: SAP HANA SQL Command Network Protocol Specification. Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;

/// SAP HANA SQL Command Network Protocol (`saphdb`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SaphdbSpec {
    /// 64-bit HANA session ID (`sessionid`, range/enum: `0..=18446744073709551615`).
    pub sessionid: Option<u64>,
    /// Sequential packet counter within session (`packetcount`, range/enum: `0..=4294967295`).
    pub packetcount: Option<u32>,
    /// Used byte length of variable segment buffer (auto-computed if omitted) (`varpartlen`, range/enum: `0..=65536`).
    pub varpartlen: Option<u32>,
    /// Allocated size of variable segment buffer (`varpartsize`, range/enum: `0..=65536`).
    pub varpartsize: Option<u32>,
    /// Number of segments in packet (`numsegm`, range/enum: `0..=65535`).
    pub numsegm: Option<u16>,
    /// Packet options bitmask (e.g., compressed) (`packetopts`, range/enum: `0..=255`).
    pub packetopts: Option<u8>,
    /// First segment length in bytes (`segmlen`, range/enum: `24..=65536`).
    pub segmlen: Option<u32>,
    /// First segment buffer offset (`segmofs`, range/enum: `0..=65536`).
    pub segmofs: Option<u32>,
    /// Number of parts in first segment (`numparts`, range/enum: `0..=65535`).
    pub numparts: Option<u16>,
    /// 1-based segment sequence number (`segmnum`, range/enum: `1..=65535`).
    pub segmnum: Option<u16>,
    /// Segment kind (1=Request, 2=Reply, 5=Error) (`segmkind`, range/enum: `0..=5`).
    pub segmkind: Option<u8>,
    /// SQL Command message type (e.g., 2=ExecuteDirect, 65=Authenticate) (`msgtype`, range/enum: `0..=255`).
    pub msgtype: Option<u8>,
    /// Auto-commit immediately flag (`commit`, range/enum: `0..=1`).
    pub commit: Option<u8>,
}

impl<'a> SaphdbSpec {
    /// Applies a single parsed `saphdb` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("sessionid", FieldVal::U64(v)) => self.sessionid = Some(*v),
            ("packetcount", FieldVal::U64(v)) => {
                self.packetcount = Some(u32::try_from(*v).map_err(|_| "packetcount out of range")?)
            }
            ("varpartlen", FieldVal::U64(v)) => {
                self.varpartlen = Some(u32::try_from(*v).map_err(|_| "varpartlen out of range")?)
            }
            ("varpartsize", FieldVal::U64(v)) => {
                self.varpartsize = Some(u32::try_from(*v).map_err(|_| "varpartsize out of range")?)
            }
            ("numsegm", FieldVal::U64(v)) => {
                self.numsegm = Some(u16::try_from(*v).map_err(|_| "numsegm out of range")?)
            }
            ("packetopts", FieldVal::U64(v)) => {
                self.packetopts = Some(u8::try_from(*v).map_err(|_| "packetopts out of range")?)
            }
            ("segmlen", FieldVal::U64(v)) => {
                self.segmlen = Some(u32::try_from(*v).map_err(|_| "segmlen out of range")?)
            }
            ("segmofs", FieldVal::U64(v)) => {
                self.segmofs = Some(u32::try_from(*v).map_err(|_| "segmofs out of range")?)
            }
            ("numparts", FieldVal::U64(v)) => {
                self.numparts = Some(u16::try_from(*v).map_err(|_| "numparts out of range")?)
            }
            ("segmnum", FieldVal::U64(v)) => {
                self.segmnum = Some(u16::try_from(*v).map_err(|_| "segmnum out of range")?)
            }
            ("segmkind", FieldVal::U64(v)) => {
                self.segmkind = Some(u8::try_from(*v).map_err(|_| "segmkind out of range")?)
            }
            ("msgtype", FieldVal::U64(v)) => {
                self.msgtype = Some(u8::try_from(*v).map_err(|_| "msgtype out of range")?)
            }
            ("commit", FieldVal::U64(v)) => {
                self.commit = Some(u8::try_from(*v).map_err(|_| "commit out of range")?)
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
