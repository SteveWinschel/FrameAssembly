//! Realtek Remote Control Protocol (RRCP) (`rrcp`) Abstract Syntax Tree definitions.
//!
//! Standard: OpenRRCP / Realtek RTL8324/8326 Spec. Layer: `L2` (`L2MacOnly`).

use crate::ast::field_bag::FieldVal;

/// Realtek Remote Control Protocol (RRCP) (`rrcp`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RrcpSpec {
    /// Realtek protocol selector (0x01 = RRCP) (`proto`, range/enum: `1..255`).
    pub proto: Option<u8>,
    /// Opcode (0=Hello, 1=Get, 2=Set) (`opcode`, range/enum: `0..2`).
    pub opcode: Option<u8>,
    /// Reply flag (bit 7 of opcode byte) (`reply`, range/enum: `bool`).
    pub reply: Option<bool>,
    /// 16-bit RRCP authentication key (`authkey`, range/enum: `0..65535`).
    pub authkey: Option<u16>,
    /// Switch ASIC register address (LE) (`regaddr`, range/enum: `0..65535`).
    pub regaddr: Option<u16>,
    /// Switch ASIC register data (LE) (`regdata`, range/enum: `0..65535`).
    pub regdata: Option<u16>,
    /// Downlink port number in Hello reply (`downlink`, range/enum: `0..255`).
    pub downlink: Option<u8>,
    /// Uplink port number in Hello reply (`uplink`, range/enum: `0..255`).
    pub uplink: Option<u8>,
    /// Uplink switch MAC in Hello reply (`uplinkmac`, range/enum: `MAC`).
    pub uplinkmac: Option<[u8; 6]>,
    /// Realtek switch chip ID (`chipid`, range/enum: `0..65535`).
    pub chipid: Option<u16>,
    /// Vendor ID in Hello reply (`vendorid`, range/enum: `0..4294967295`).
    pub vendorid: Option<u32>,
    /// Shorthand for opcode=0 (`hello`, range/enum: `bool`).
    pub hello: Option<bool>,
    /// Shorthand for opcode=1 (`get`, range/enum: `bool`).
    pub get: Option<bool>,
    /// Shorthand for opcode=2 (`set`, range/enum: `bool`).
    pub set: Option<bool>,
}

impl<'a> RrcpSpec {
    /// Applies a single parsed `rrcp` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("proto", FieldVal::U64(v)) => {
                self.proto = Some(u8::try_from(*v).map_err(|_| "proto out of range")?)
            }
            ("opcode", FieldVal::U64(v)) => {
                self.opcode = Some(u8::try_from(*v).map_err(|_| "opcode out of range")?)
            }
            ("reply", FieldVal::Bool(v)) => self.reply = Some(*v),
            ("reply", FieldVal::Flag) => self.reply = Some(true),
            ("authkey", FieldVal::U64(v)) => {
                self.authkey = Some(u16::try_from(*v).map_err(|_| "authkey out of range")?)
            }
            ("regaddr", FieldVal::U64(v)) => {
                self.regaddr = Some(u16::try_from(*v).map_err(|_| "regaddr out of range")?)
            }
            ("regdata", FieldVal::U64(v)) => {
                self.regdata = Some(u16::try_from(*v).map_err(|_| "regdata out of range")?)
            }
            ("downlink", FieldVal::U64(v)) => {
                self.downlink = Some(u8::try_from(*v).map_err(|_| "downlink out of range")?)
            }
            ("uplink", FieldVal::U64(v)) => {
                self.uplink = Some(u8::try_from(*v).map_err(|_| "uplink out of range")?)
            }
            ("uplinkmac", FieldVal::Mac(v)) => self.uplinkmac = Some(*v),
            ("chipid", FieldVal::U64(v)) => {
                self.chipid = Some(u16::try_from(*v).map_err(|_| "chipid out of range")?)
            }
            ("vendorid", FieldVal::U64(v)) => {
                self.vendorid = Some(u32::try_from(*v).map_err(|_| "vendorid out of range")?)
            }
            ("hello", FieldVal::Bool(v)) => self.hello = Some(*v),
            ("hello", FieldVal::Flag) => self.hello = Some(true),
            ("get", FieldVal::Bool(v)) => self.get = Some(*v),
            ("get", FieldVal::Flag) => self.get = Some(true),
            ("set", FieldVal::Bool(v)) => self.set = Some(*v),
            ("set", FieldVal::Flag) => self.set = Some(true),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
