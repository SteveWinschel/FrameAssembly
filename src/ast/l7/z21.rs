//! Roco Z21 LAN Digital Command Control Protocol (`z21`) Abstract Syntax Tree definitions.
//!
//! Standard: Roco/Fleischmann Z21 LAN Protocol v1.13 (UDP 21105-21106). Layer: `L7` (`L7Udp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// Roco Z21 LAN Digital Command Control Protocol (`z21`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Z21Spec {
    /// Z21 LE header command (0x0010=GET_SERIAL, 0x001a=GET_HWINFO, 0x0030=LOGOFF, 0x0040=LAN_X, 0x0050=SET_BROADCASTFLAGS, 0x0085=GET_SYSTEMSTATE) (`z21cmd`, range/enum: `0x0010..0x00c4`).
    pub z21cmd: Option<u16>,
    /// Nested X-Bus header byte for LAN_X (0x0040) (`xheader`, range/enum: `0..255`).
    pub xheader: Option<u8>,
    /// X-Bus DB0 subcommand (`xdb0`, range/enum: `0..255`).
    pub xdb0: Option<u8>,
    /// DCC locomotive address (`locoaddr`, range/enum: `1..9999`).
    pub locoaddr: Option<u16>,
    /// Locomotive speed step (`speed`, range/enum: `0..127`).
    pub speed: Option<u8>,
    /// Locomotive forward direction bit (`direction`, range/enum: `bool`).
    pub direction: bool,
    /// DCC function number (`funcnum`, range/enum: `0..31`).
    pub funcnum: Option<u8>,
    /// Function toggle (0=off, 1=on, 2=toggle) (`funcstate`, range/enum: `0..2`).
    pub funcstate: Option<u8>,
    /// Turnout accessory address (`turnoutaddr`, range/enum: `1..2048`).
    pub turnoutaddr: Option<u16>,
    /// Broadcast subscription bitmask (`bcastflags`, range/enum: `0..4294967295`).
    pub bcastflags: Option<u32>,
    /// Z21 hardware serial number (`serialno`, range/enum: `0..4294967295`).
    pub serialno: Option<u32>,
    /// Optional raw command body (`bodyhex`, range/enum: `bytes`).
    pub bodyhex: Option<Vec<u8>>,
}

impl<'a> Z21Spec {
    /// Applies a single parsed `z21` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("z21cmd", FieldVal::U64(v)) => {
                self.z21cmd = Some(u16::try_from(*v).map_err(|_| "z21cmd out of range")?)
            }
            ("xheader", FieldVal::U64(v)) => {
                self.xheader = Some(u8::try_from(*v).map_err(|_| "xheader out of range")?)
            }
            ("xdb0", FieldVal::U64(v)) => {
                self.xdb0 = Some(u8::try_from(*v).map_err(|_| "xdb0 out of range")?)
            }
            ("locoaddr", FieldVal::U64(v)) => {
                self.locoaddr = Some(u16::try_from(*v).map_err(|_| "locoaddr out of range")?)
            }
            ("speed", FieldVal::U64(v)) => {
                self.speed = Some(u8::try_from(*v).map_err(|_| "speed out of range")?)
            }
            ("direction", FieldVal::Flag) => self.direction = true,
            ("funcnum", FieldVal::U64(v)) => {
                self.funcnum = Some(u8::try_from(*v).map_err(|_| "funcnum out of range")?)
            }
            ("funcstate", FieldVal::U64(v)) => {
                self.funcstate = Some(u8::try_from(*v).map_err(|_| "funcstate out of range")?)
            }
            ("turnoutaddr", FieldVal::U64(v)) => {
                self.turnoutaddr = Some(u16::try_from(*v).map_err(|_| "turnoutaddr out of range")?)
            }
            ("bcastflags", FieldVal::U64(v)) => {
                self.bcastflags = Some(u32::try_from(*v).map_err(|_| "bcastflags out of range")?)
            }
            ("serialno", FieldVal::U64(v)) => {
                self.serialno = Some(u32::try_from(*v).map_err(|_| "serialno out of range")?)
            }
            ("bodyhex", FieldVal::Bytes(v)) => self.bodyhex = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
