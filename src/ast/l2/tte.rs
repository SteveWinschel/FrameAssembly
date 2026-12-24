//! TTEthernet (SAE AS6802 Protocol Control Frame) (`tte`) Abstract Syntax Tree definitions.
//!
//! Standard: SAE AS6802 (TTEthernet). Layer: `L2` (`L2MacOnly`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// TTEthernet (SAE AS6802 Protocol Control Frame) (`tte`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct TteSpec<'a> {
    /// TT-Ethernet dst MAC constant field (0x02000000) (`constfield`, range/enum: `0..=4294967295`).
    pub constfield: Option<u32>,
    /// Critical Traffic Identifier (low 16 bits of dst MAC) (`ctid`, range/enum: `0..=65535`).
    pub ctid: Option<u16>,
    /// AS6802 Integration Cycle (`cycle`, range/enum: `0..=4294967295`).
    pub cycle: Option<u32>,
    /// 32-bit Membership New bitmask (`membership`, range/enum: `0..=4294967295`).
    pub membership: Option<u32>,
    /// Synchronization priority (`syncprio`, range/enum: `0..=255`).
    pub syncprio: Option<u8>,
    /// Synchronization domain (`syncdomain`, range/enum: `0..=255`).
    pub syncdomain: Option<u8>,
    /// 4-bit PCF frame type (IN=2, CS=4, CA=8) (`pcftype`, range/enum: `unknown|in|cs|ca|u8`).
    pub pcftype: Option<&'a str>,
    /// 64-bit transparent clock value (`transclock`, range/enum: `0..=u64::MAX`).
    pub transclock: Option<u64>,
    /// Trailing reserved bytes (`reserved`, range/enum: `0..=46 bytes`).
    pub reserved: Option<Vec<u8>>,
    /// Header padding field (`pad`, range/enum: `0..=65535`).
    pub pad: Option<u16>,
}

impl<'a> TteSpec<'a> {
    /// Applies a single parsed `tte` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("constfield", FieldVal::U64(v)) => {
                self.constfield = Some(u32::try_from(*v).map_err(|_| "constfield out of range")?)
            }
            ("ctid", FieldVal::U64(v)) => {
                self.ctid = Some(u16::try_from(*v).map_err(|_| "ctid out of range")?)
            }
            ("cycle", FieldVal::U64(v)) => {
                self.cycle = Some(u32::try_from(*v).map_err(|_| "cycle out of range")?)
            }
            ("membership", FieldVal::U64(v)) => {
                self.membership = Some(u32::try_from(*v).map_err(|_| "membership out of range")?)
            }
            ("syncprio", FieldVal::U64(v)) => {
                self.syncprio = Some(u8::try_from(*v).map_err(|_| "syncprio out of range")?)
            }
            ("syncdomain", FieldVal::U64(v)) => {
                self.syncdomain = Some(u8::try_from(*v).map_err(|_| "syncdomain out of range")?)
            }
            ("pcftype", FieldVal::Str(v)) => self.pcftype = Some(*v),
            ("transclock", FieldVal::U64(v)) => self.transclock = Some(*v),
            ("reserved", FieldVal::Bytes(v)) => self.reserved = Some(v.clone()),
            ("pad", FieldVal::U64(v)) => {
                self.pad = Some(u16::try_from(*v).map_err(|_| "pad out of range")?)
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
