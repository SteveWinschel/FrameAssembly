//! IS-IS over IPv4 (`isisipv4`) Abstract Syntax Tree definitions.
//!
//! Standard: RFC 5303 / ISO/IEC 10589 (IANA 124). Layer: `L3` (`L3Raw`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// IS-IS over IPv4 (`isisipv4`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Isisipv4Spec {
    /// Intradomain routing protocol discriminator (0x83) (`irpd`, range/enum: `0..255`).
    pub irpd: Option<u8>,
    /// Length indicator (`hdrlen`, range/enum: `8..255`).
    pub hdrlen: Option<u8>,
    /// IS-IS version/protocol ID extension (`version`, range/enum: `1..255`).
    pub version: Option<u8>,
    /// System ID length (0=6 octets) (`idlen`, range/enum: `0..8`).
    pub idlen: Option<u8>,
    /// PDU type (15=L1 IIH, 16=L2 IIH, 17=P2P IIH, 18=L1 LSP, 20=L2 LSP) (`pdutype`, range/enum: `1..255`).
    pub pdutype: Option<u8>,
    /// Circuit type (1=L1, 2=L2, 3=L1/L2) (`circtype`, range/enum: `0..3`).
    pub circtype: Option<u8>,
    /// Source System ID (`sysid`, range/enum: `6bytes`).
    pub sysid: Option<Vec<u8>>,
    /// Holding timer in seconds (`holdtime`, range/enum: `0..65535`).
    pub holdtime: Option<u16>,
    /// PDU length in octets (`pdulen`, range/enum: `20..65535`).
    pub pdulen: Option<u16>,
    /// Local circuit ID (`localcid`, range/enum: `0..255`).
    pub localcid: Option<u8>,
}

impl<'a> Isisipv4Spec {
    /// Applies a single parsed `isisipv4` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("irpd", FieldVal::U64(v)) => {
                self.irpd = Some(u8::try_from(*v).map_err(|_| "irpd out of range")?);
            }
            ("hdrlen", FieldVal::U64(v)) => {
                self.hdrlen = Some(u8::try_from(*v).map_err(|_| "hdrlen out of range")?);
            }
            ("version", FieldVal::U64(v)) => {
                self.version = Some(u8::try_from(*v).map_err(|_| "version out of range")?);
            }
            ("idlen", FieldVal::U64(v)) => {
                self.idlen = Some(u8::try_from(*v).map_err(|_| "idlen out of range")?);
            }
            ("pdutype", FieldVal::U64(v)) => {
                self.pdutype = Some(u8::try_from(*v).map_err(|_| "pdutype out of range")?);
            }
            ("circtype", FieldVal::U64(v)) => {
                self.circtype = Some(u8::try_from(*v).map_err(|_| "circtype out of range")?);
            }
            ("sysid", FieldVal::Bytes(v)) => self.sysid = Some(v.clone()),
            ("holdtime", FieldVal::U64(v)) => {
                self.holdtime = Some(u16::try_from(*v).map_err(|_| "holdtime out of range")?);
            }
            ("pdulen", FieldVal::U64(v)) => {
                self.pdulen = Some(u16::try_from(*v).map_err(|_| "pdulen out of range")?);
            }
            ("localcid", FieldVal::U64(v)) => {
                self.localcid = Some(u8::try_from(*v).map_err(|_| "localcid out of range")?);
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
