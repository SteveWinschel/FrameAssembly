//! Microsoft Media Server Protocol (MMS) (`msmms`) Abstract Syntax Tree definitions.
//!
//! Standard: MS-MMSP (Microsoft Media Server). Layer: `L7` (`L7DualTcpUdp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// Microsoft Media Server Protocol (MMS) (`msmms`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct MsmmsSpec {
    /// LE rep/direction word (`rep`, range/enum: `0..=4294967295`).
    pub rep: Option<u32>,
    /// LE command signature (0xB00BFACE) (`signature`, range/enum: `0..=4294967295`).
    pub signature: Option<u32>,
    /// Protocol type (0x20534D4D = 'MMS ') (`protoid`, range/enum: `0..=4294967295`).
    pub protoid: Option<u32>,
    /// Length until end in 8-byte blocks (`blocks`, range/enum: `0..=65535`).
    pub blocks: Option<u32>,
    /// LE sequence number (`seqno`, range/enum: `0..=4294967295`).
    pub seqno: Option<u32>,
    /// LE 64-bit timestamp (`timestamp`, range/enum: `0..=u64::MAX`).
    pub timestamp: Option<u64>,
    /// MMS command ID (`cmd`, range/enum: `0..=65535`).
    pub cmd: Option<u16>,
    /// Command direction (`cmddir`, range/enum: `0..=65535`).
    pub cmddir: Option<u16>,
    /// Trailing MMS command body bytes (`data`, range/enum: `0..=1024 bytes`).
    pub data: Option<Vec<u8>>,
    /// Optional prefix parameter (`prefix`, range/enum: `0..=4294967295`).
    pub prefix: Option<u32>,
}

impl<'a> MsmmsSpec {
    /// Applies a single parsed `msmms` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("rep", FieldVal::U64(v)) => {
                self.rep = Some(u32::try_from(*v).map_err(|_| "rep out of range")?)
            }
            ("signature", FieldVal::U64(v)) => {
                self.signature = Some(u32::try_from(*v).map_err(|_| "signature out of range")?)
            }
            ("protoid", FieldVal::U64(v)) => {
                self.protoid = Some(u32::try_from(*v).map_err(|_| "protoid out of range")?)
            }
            ("blocks", FieldVal::U64(v)) => {
                self.blocks = Some(u32::try_from(*v).map_err(|_| "blocks out of range")?)
            }
            ("seqno", FieldVal::U64(v)) => {
                self.seqno = Some(u32::try_from(*v).map_err(|_| "seqno out of range")?)
            }
            ("timestamp", FieldVal::U64(v)) => self.timestamp = Some(*v),
            ("cmd", FieldVal::U64(v)) => {
                self.cmd = Some(u16::try_from(*v).map_err(|_| "cmd out of range")?)
            }
            ("cmddir", FieldVal::U64(v)) => {
                self.cmddir = Some(u16::try_from(*v).map_err(|_| "cmddir out of range")?)
            }
            ("data", FieldVal::Bytes(v)) => self.data = Some(v.clone()),
            ("prefix", FieldVal::U64(v)) => {
                self.prefix = Some(u32::try_from(*v).map_err(|_| "prefix out of range")?)
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
