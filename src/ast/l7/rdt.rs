//! Real Data Transport (RDT) (`rdt`) Abstract Syntax Tree definitions.
//!
//! Standard: RealNetworks RDT Protocol (UDP 6970). Layer: `L7` (`L7Udp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// Real Data Transport (RDT) (`rdt`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RdtSpec {
    /// Bit 7 length-included flag (`lengthincl`, range/enum: `true|false`).
    pub lengthincl: Option<bool>,
    /// Bit 6 need-reliable flag (`needreliable`, range/enum: `true|false`).
    pub needreliable: Option<bool>,
    /// 5-bit stream identifier (`streamid`, range/enum: `0..=31`).
    pub streamid: Option<u8>,
    /// Bit 0 is-reliable flag (`isreliable`, range/enum: `true|false`).
    pub isreliable: Option<bool>,
    /// 16-bit RDT sequence number (`rdtseq`, range/enum: `0..=65535`).
    pub rdtseq: Option<u16>,
    /// Back-to-back packet flag (`backtoback`, range/enum: `true|false`).
    pub backtoback: Option<bool>,
    /// Slow-data flag (`slowdata`, range/enum: `true|false`).
    pub slowdata: Option<bool>,
    /// 6-bit ASM rule number (`asmrule`, range/enum: `0..=63`).
    pub asmrule: Option<u8>,
    /// 32-bit presentation timestamp (`timestamp`, range/enum: `0..=4294967295`).
    pub timestamp: Option<u32>,
    /// Media data payload bytes (`bodyhex`, range/enum: `0..1200 bytes hex`).
    pub bodyhex: Option<Vec<u8>>,
}

impl<'a> RdtSpec {
    /// Applies a single parsed `rdt` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("lengthincl", FieldVal::Bool(v)) => self.lengthincl = Some(*v),
            ("lengthincl", FieldVal::Flag) => self.lengthincl = Some(true),
            ("needreliable", FieldVal::Bool(v)) => self.needreliable = Some(*v),
            ("needreliable", FieldVal::Flag) => self.needreliable = Some(true),
            ("streamid", FieldVal::U64(v)) => {
                self.streamid = Some(u8::try_from(*v).map_err(|_| "streamid out of range")?)
            }
            ("isreliable", FieldVal::Bool(v)) => self.isreliable = Some(*v),
            ("isreliable", FieldVal::Flag) => self.isreliable = Some(true),
            ("rdtseq", FieldVal::U64(v)) => {
                self.rdtseq = Some(u16::try_from(*v).map_err(|_| "rdtseq out of range")?)
            }
            ("backtoback", FieldVal::Bool(v)) => self.backtoback = Some(*v),
            ("backtoback", FieldVal::Flag) => self.backtoback = Some(true),
            ("slowdata", FieldVal::Bool(v)) => self.slowdata = Some(*v),
            ("slowdata", FieldVal::Flag) => self.slowdata = Some(true),
            ("asmrule", FieldVal::U64(v)) => {
                self.asmrule = Some(u8::try_from(*v).map_err(|_| "asmrule out of range")?)
            }
            ("timestamp", FieldVal::U64(v)) => {
                self.timestamp = Some(u32::try_from(*v).map_err(|_| "timestamp out of range")?)
            }
            ("bodyhex", FieldVal::Bytes(v)) => self.bodyhex = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
