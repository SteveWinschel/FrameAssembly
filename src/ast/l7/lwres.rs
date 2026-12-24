//! BIND9 Lightweight Resolver (`lwres`) Abstract Syntax Tree definitions.
//!
//! Standard: ISC BIND9 LWRES. Layer: `L7` (`L7Udp`).

use crate::ast::field_bag::FieldVal;

/// BIND9 Lightweight Resolver (`lwres`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct LwresSpec<'a> {
    /// Opcode 0x00000000 (Noop) (`noop`, range/enum: `bool`).
    pub noop: bool,
    /// Opcode 0x00010001 (GetAddrsByName) (`gabn`, range/enum: `bool`).
    pub gabn: bool,
    /// Opcode 0x00010002 (GetNameByAddr) (`gnba`, range/enum: `bool`).
    pub gnba: bool,
    /// Opcode 0x00010003 (GetRDatasByName) (`grbn`, range/enum: `bool`).
    pub grbn: bool,
    /// LWRES version (`version`, range/enum: `0..65535`).
    pub version: Option<u16>,
    /// Packet flags (bit 0=response) (`pktflags`, range/enum: `0..65535`).
    pub pktflags: Option<u16>,
    /// Request serial number (`serial`, range/enum: `0..4294967295`).
    pub serial: Option<u32>,
    /// LWRES operation code (`opcode`, range/enum: `0..4294967295`).
    pub opcode: Option<u32>,
    /// Result code (0=Success) (`result`, range/enum: `0..4294967295`).
    pub result: Option<u32>,
    /// Max receive length (`recvlen`, range/enum: `0..4294967295`).
    pub recvlen: Option<u32>,
    /// Auth type (`authtype`, range/enum: `0..65535`).
    pub authtype: Option<u16>,
    /// Optional hostname payload for gabn/grbn (`queryname`, range/enum: `DNS name`).
    pub queryname: Option<&'a str>,
}

impl<'a> LwresSpec<'a> {
    /// Applies a single parsed `lwres` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("noop", FieldVal::Flag) => self.noop = true,
            ("gabn", FieldVal::Flag) => self.gabn = true,
            ("gnba", FieldVal::Flag) => self.gnba = true,
            ("grbn", FieldVal::Flag) => self.grbn = true,
            ("version", FieldVal::U64(v)) => {
                self.version = Some(u16::try_from(*v).map_err(|_| "version out of range")?)
            }
            ("pktflags", FieldVal::U64(v)) => {
                self.pktflags = Some(u16::try_from(*v).map_err(|_| "pktflags out of range")?)
            }
            ("serial", FieldVal::U64(v)) => {
                self.serial = Some(u32::try_from(*v).map_err(|_| "serial out of range")?)
            }
            ("opcode", FieldVal::U64(v)) => {
                self.opcode = Some(u32::try_from(*v).map_err(|_| "opcode out of range")?)
            }
            ("result", FieldVal::U64(v)) => {
                self.result = Some(u32::try_from(*v).map_err(|_| "result out of range")?)
            }
            ("recvlen", FieldVal::U64(v)) => {
                self.recvlen = Some(u32::try_from(*v).map_err(|_| "recvlen out of range")?)
            }
            ("authtype", FieldVal::U64(v)) => {
                self.authtype = Some(u16::try_from(*v).map_err(|_| "authtype out of range")?)
            }
            ("queryname", FieldVal::Str(v)) => self.queryname = Some(*v),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
