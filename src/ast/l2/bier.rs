//! Bit Index Explicit Replication (BIER, RFC 8296) (`bier`) Abstract Syntax Tree definitions.
//!
//! Standard: RFC 8296 (EtherType 0xAB37 non-MPLS / MPLS BIFT). Layer: `L2` (`L2MacOnly`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// Bit Index Explicit Replication (BIER, RFC 8296) (`bier`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct BierSpec {
    /// 20-bit BIFT identifier (`biftid`, range/enum: `0..1048575`).
    pub biftid: Option<u32>,
    /// 3-bit Traffic Class (`tcval`, range/enum: `0..7`).
    pub tcval: Option<u8>,
    /// Bottom-of-Stack bit (0 in non-MPLS) (`sbit`, range/enum: `bool`).
    pub sbit: Option<bool>,
    /// BIER TTL (`bierttl`, range/enum: `0..255`).
    pub bierttl: Option<u8>,
    /// Header nibble (0x5) (`nibble`, range/enum: `0..15`).
    pub nibble: Option<u8>,
    /// BIER version (0) (`ver`, range/enum: `0..15`).
    pub ver: Option<u8>,
    /// BitString length code (1=64b, 2=128b, 3=256b) (`bsl`, range/enum: `1..7`).
    pub bsl: Option<u8>,
    /// 20-bit entropy value (`entropy`, range/enum: `0..1048575`).
    pub entropy: Option<u32>,
    /// 2-bit OAM field (`oam`, range/enum: `0..3`).
    pub oam: Option<u8>,
    /// Next protocol (1=MPLS-down, 3=Ethernet, 4=IPv4, 6=IPv6) (`proto`, range/enum: `1..255`).
    pub proto: Option<u8>,
    /// BFIR-id (`bfirid`, range/enum: `0..65535`).
    pub bfirid: Option<u16>,
    /// Target BitString mask (`bitstring`, range/enum: `bytes`).
    pub bitstring: Option<Vec<u8>>,
}

impl<'a> BierSpec {
    /// Applies a single parsed `bier` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("biftid", FieldVal::U64(v)) => {
                self.biftid = Some(u32::try_from(*v).map_err(|_| "biftid out of range")?);
            }
            ("tcval", FieldVal::U64(v)) => {
                self.tcval = Some(u8::try_from(*v).map_err(|_| "tcval out of range")?);
            }
            ("sbit", FieldVal::Bool(v)) => self.sbit = Some(*v),
            ("sbit", FieldVal::Flag) => self.sbit = Some(true),
            ("bierttl", FieldVal::U64(v)) => {
                self.bierttl = Some(u8::try_from(*v).map_err(|_| "bierttl out of range")?);
            }
            ("nibble", FieldVal::U64(v)) => {
                self.nibble = Some(u8::try_from(*v).map_err(|_| "nibble out of range")?);
            }
            ("ver", FieldVal::U64(v)) => {
                self.ver = Some(u8::try_from(*v).map_err(|_| "ver out of range")?);
            }
            ("bsl", FieldVal::U64(v)) => {
                self.bsl = Some(u8::try_from(*v).map_err(|_| "bsl out of range")?);
            }
            ("entropy", FieldVal::U64(v)) => {
                self.entropy = Some(u32::try_from(*v).map_err(|_| "entropy out of range")?);
            }
            ("oam", FieldVal::U64(v)) => {
                self.oam = Some(u8::try_from(*v).map_err(|_| "oam out of range")?);
            }
            ("proto", FieldVal::U64(v)) => {
                self.proto = Some(u8::try_from(*v).map_err(|_| "proto out of range")?);
            }
            ("bfirid", FieldVal::U64(v)) => {
                self.bfirid = Some(u16::try_from(*v).map_err(|_| "bfirid out of range")?);
            }
            ("bitstring", FieldVal::Bytes(v)) => self.bitstring = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
