//! Media Independent Network Transport (MINT) (`mint`) Abstract Syntax Tree definitions.
//!
//! Standard: Extreme/Motorola WiNG MINT. Layer: `L7` (`L7Udp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// Media Independent Network Transport (MINT) (`mint`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct MintSpec {
    /// MINT hop TTL (`mintttl`, range/enum: `0..=255`).
    pub mintttl: Option<u8>,
    /// Leading header byte (`hdrunk1`, range/enum: `0..=255`).
    pub hdrunk1: Option<u8>,
    /// Header word field (`hdrunk2`, range/enum: `0..=65535`).
    pub hdrunk2: Option<u16>,
    /// Destination MINT ID (0x11223344) (`dstid`, range/enum: `0..=4294967295`).
    pub dstid: Option<u32>,
    /// Source MINT ID (0x55667788) (`srcid`, range/enum: `0..=4294967295`).
    pub srcid: Option<u32>,
    /// MINT destination port (`mdstport`, range/enum: `0..=65535`).
    pub mdstport: Option<u16>,
    /// MINT source port (`msrcport`, range/enum: `0..=65535`).
    pub msrcport: Option<u16>,
    /// MINT control payload bytes (`ctrl`, range/enum: `0..=64 bytes`).
    pub ctrl: Option<Vec<u8>>,
    /// Optional bridged VLAN ID tag (`vlanid`, range/enum: `0..=4095`).
    pub vlanid: Option<u16>,
    /// Optional control flags (`flags`, range/enum: `0..=255`).
    pub flags: Option<u8>,
}

impl<'a> MintSpec {
    /// Applies a single parsed `mint` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("mintttl", FieldVal::U64(v)) => {
                self.mintttl = Some(u8::try_from(*v).map_err(|_| "mintttl out of range")?)
            }
            ("hdrunk1", FieldVal::U64(v)) => {
                self.hdrunk1 = Some(u8::try_from(*v).map_err(|_| "hdrunk1 out of range")?)
            }
            ("hdrunk2", FieldVal::U64(v)) => {
                self.hdrunk2 = Some(u16::try_from(*v).map_err(|_| "hdrunk2 out of range")?)
            }
            ("dstid", FieldVal::U64(v)) => {
                self.dstid = Some(u32::try_from(*v).map_err(|_| "dstid out of range")?)
            }
            ("srcid", FieldVal::U64(v)) => {
                self.srcid = Some(u32::try_from(*v).map_err(|_| "srcid out of range")?)
            }
            ("mdstport", FieldVal::U64(v)) => {
                self.mdstport = Some(u16::try_from(*v).map_err(|_| "mdstport out of range")?)
            }
            ("msrcport", FieldVal::U64(v)) => {
                self.msrcport = Some(u16::try_from(*v).map_err(|_| "msrcport out of range")?)
            }
            ("ctrl", FieldVal::Bytes(v)) => self.ctrl = Some(v.clone()),
            ("vlanid", FieldVal::U64(v)) => {
                self.vlanid = Some(u16::try_from(*v).map_err(|_| "vlanid out of range")?)
            }
            ("flags", FieldVal::U64(v)) => {
                self.flags = Some(u8::try_from(*v).map_err(|_| "flags out of range")?)
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
