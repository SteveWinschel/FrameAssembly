//! DEC Spanning Tree Protocol (DEC STP) (`decstp`) Abstract Syntax Tree definitions.
//!
//! Standard: DEC Bridge Protocol (pre-IEEE 802.1D). Layer: `L2` (`L2MacOnly`).

use crate::ast::field_bag::FieldVal;

/// DEC Spanning Tree Protocol (DEC STP) (`decstp`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DecstpSpec {
    /// DEC STP protocol ID (0x81) (`protoid`, range/enum: `0..255`).
    pub protoid: Option<u8>,
    /// DEC STP version (`version`, range/enum: `0..255`).
    pub version: Option<u8>,
    /// BPDU type (1=TCN, 2=Hello) (`bpdutype`, range/enum: `1..2`).
    pub bpdutype: Option<u8>,
    /// BPDU flags byte (`flags`, range/enum: `0..255`).
    pub flags: Option<u8>,
    /// Root bridge priority (`rootprio`, range/enum: `0..65535`).
    pub rootprio: Option<u16>,
    /// Root bridge MAC (`rootmac`, range/enum: `MAC`).
    pub rootmac: Option<[u8; 6]>,
    /// Root path cost (`rootcost`, range/enum: `0..65535`).
    pub rootcost: Option<u16>,
    /// Designated bridge priority (`bridgeprio`, range/enum: `0..65535`).
    pub bridgeprio: Option<u16>,
    /// Designated bridge MAC (`bridgemac`, range/enum: `MAC`).
    pub bridgemac: Option<[u8; 6]>,
    /// Designated port ID (`portid`, range/enum: `0..255`).
    pub portid: Option<u8>,
    /// Message age (seconds) (`msgage`, range/enum: `0..255`).
    pub msgage: Option<u8>,
    /// Max age (seconds) (`maxage`, range/enum: `0..255`).
    pub maxage: Option<u8>,
    /// Hello time (seconds) (`hellotime`, range/enum: `0..255`).
    pub hellotime: Option<u8>,
    /// Forward delay (seconds) (`fwddelay`, range/enum: `0..255`).
    pub fwddelay: Option<u8>,
}

impl<'a> DecstpSpec {
    /// Applies a single parsed `decstp` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("protoid", FieldVal::U64(v)) => {
                self.protoid = Some(u8::try_from(*v).map_err(|_| "protoid out of range")?)
            }
            ("version", FieldVal::U64(v)) => {
                self.version = Some(u8::try_from(*v).map_err(|_| "version out of range")?)
            }
            ("bpdutype", FieldVal::U64(v)) => {
                self.bpdutype = Some(u8::try_from(*v).map_err(|_| "bpdutype out of range")?)
            }
            ("flags", FieldVal::U64(v)) => {
                self.flags = Some(u8::try_from(*v).map_err(|_| "flags out of range")?)
            }
            ("rootprio", FieldVal::U64(v)) => {
                self.rootprio = Some(u16::try_from(*v).map_err(|_| "rootprio out of range")?)
            }
            ("rootmac", FieldVal::Mac(v)) => self.rootmac = Some(*v),
            ("rootcost", FieldVal::U64(v)) => {
                self.rootcost = Some(u16::try_from(*v).map_err(|_| "rootcost out of range")?)
            }
            ("bridgeprio", FieldVal::U64(v)) => {
                self.bridgeprio = Some(u16::try_from(*v).map_err(|_| "bridgeprio out of range")?)
            }
            ("bridgemac", FieldVal::Mac(v)) => self.bridgemac = Some(*v),
            ("portid", FieldVal::U64(v)) => {
                self.portid = Some(u8::try_from(*v).map_err(|_| "portid out of range")?)
            }
            ("msgage", FieldVal::U64(v)) => {
                self.msgage = Some(u8::try_from(*v).map_err(|_| "msgage out of range")?)
            }
            ("maxage", FieldVal::U64(v)) => {
                self.maxage = Some(u8::try_from(*v).map_err(|_| "maxage out of range")?)
            }
            ("hellotime", FieldVal::U64(v)) => {
                self.hellotime = Some(u8::try_from(*v).map_err(|_| "hellotime out of range")?)
            }
            ("fwddelay", FieldVal::U64(v)) => {
                self.fwddelay = Some(u8::try_from(*v).map_err(|_| "fwddelay out of range")?)
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
