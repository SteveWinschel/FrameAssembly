//! RoCEv1 / InfiniBand over Ethernet (0x8915) (`roce`) Abstract Syntax Tree definitions.
//!
//! Standard: IBTA Annex A16 RoCEv1 (EtherType 0x8915). Layer: `L2` (`L2MacOnly`).

use crate::ast::field_bag::FieldVal;
use core::net::IpAddr;

/// RoCEv1 / InfiniBand over Ethernet (0x8915) (`roce`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RoceSpec {
    /// GRH IP version nibble (6) (`grhver`, range/enum: `0..15`).
    pub grhver: Option<u8>,
    /// GRH traffic class (`tclass`, range/enum: `0..255`).
    pub tclass: Option<u8>,
    /// GRH 20-bit flow label (`flabel`, range/enum: `0..1048575`).
    pub flabel: Option<u32>,
    /// GRH payload length (`paylen`, range/enum: `0..65535`).
    pub paylen: Option<u16>,
    /// Next header (0x1B=BTH) (`nxthdr`, range/enum: `0..255`).
    pub nxthdr: Option<u8>,
    /// Hop limit (`hlim`, range/enum: `0..255`).
    pub hlim: Option<u8>,
    /// Source GID (128-bit) (`sgid`, range/enum: `ipv6`).
    pub sgid: Option<IpAddr>,
    /// Destination GID (128-bit) (`dgid`, range/enum: `ipv6`).
    pub dgid: Option<IpAddr>,
}

impl<'a> RoceSpec {
    /// Applies a single parsed `roce` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("grhver", FieldVal::U64(v)) => {
                self.grhver = Some(u8::try_from(*v).map_err(|_| "grhver out of range")?);
            }
            ("tclass", FieldVal::U64(v)) => {
                self.tclass = Some(u8::try_from(*v).map_err(|_| "tclass out of range")?);
            }
            ("flabel", FieldVal::U64(v)) => {
                self.flabel = Some(u32::try_from(*v).map_err(|_| "flabel out of range")?);
            }
            ("paylen", FieldVal::U64(v)) => {
                self.paylen = Some(u16::try_from(*v).map_err(|_| "paylen out of range")?);
            }
            ("nxthdr", FieldVal::U64(v)) => {
                self.nxthdr = Some(u8::try_from(*v).map_err(|_| "nxthdr out of range")?);
            }
            ("hlim", FieldVal::U64(v)) => {
                self.hlim = Some(u8::try_from(*v).map_err(|_| "hlim out of range")?);
            }
            ("sgid", FieldVal::Ip(v)) => self.sgid = Some(*v),
            ("dgid", FieldVal::Ip(v)) => self.dgid = Some(*v),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
