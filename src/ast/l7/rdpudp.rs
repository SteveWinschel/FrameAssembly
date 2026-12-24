//! UDP Remote Desktop Protocol (RDP-UDP) (`rdpudp`) Abstract Syntax Tree definitions.
//!
//! Standard: MS-RDPEUDP (Microsoft RDP UDP Transport, UDP 3389). Layer: `L7` (`L7Udp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// UDP Remote Desktop Protocol (RDP-UDP) (`rdpudp`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RdpudpSpec {
    /// Cumulative sequence number acknowledged (`snsourceack`, range/enum: `0..=4294967295`).
    pub snsourceack: Option<u32>,
    /// RDP-UDP header flags (0x0001=SYN, 0x0002=FIN, 0x0004=ACK, 0x0008=DATA, 0x0040=SYNLOSSY) (`uflags`, range/enum: `0..=65535`).
    pub uflags: Option<u16>,
    /// Receive window size (when ACK/SYN set) (`receivewin`, range/enum: `0..=65535`).
    pub receivewin: Option<u16>,
    /// Initial sequence number (`sninitial`, range/enum: `0..=4294967295`).
    pub sninitial: Option<u32>,
    /// Upstream MTU hint (SYN) (`mtu`, range/enum: `0..=65535`).
    pub mtu: Option<u16>,
    /// Downstream MTU hint (SYN) (`downstreammtu`, range/enum: `0..=65535`).
    pub downstreammtu: Option<u16>,
    /// Set FEC flag in uFlags (`fec`, range/enum: `true|false`).
    pub fec: Option<bool>,
    /// Set SYNLOSSY flag (`synlossy`, range/enum: `true|false`).
    pub synlossy: Option<bool>,
    /// RDP-UDP protocol version (`version`, range/enum: `1..=2`).
    pub version: Option<u16>,
    /// Optional correlation cookie hash (`cookiehash`, range/enum: `0..32 bytes hex`).
    pub cookiehash: Option<Vec<u8>>,
    /// Trailing RDP-UDP payload bytes (`bodyhex`, range/enum: `0..1200 bytes hex`).
    pub bodyhex: Option<Vec<u8>>,
}

impl<'a> RdpudpSpec {
    /// Applies a single parsed `rdpudp` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("snsourceack", FieldVal::U64(v)) => {
                self.snsourceack = Some(u32::try_from(*v).map_err(|_| "snsourceack out of range")?)
            }
            ("uflags", FieldVal::U64(v)) => {
                self.uflags = Some(u16::try_from(*v).map_err(|_| "uflags out of range")?)
            }
            ("receivewin", FieldVal::U64(v)) => {
                self.receivewin = Some(u16::try_from(*v).map_err(|_| "receivewin out of range")?)
            }
            ("sninitial", FieldVal::U64(v)) => {
                self.sninitial = Some(u32::try_from(*v).map_err(|_| "sninitial out of range")?)
            }
            ("mtu", FieldVal::U64(v)) => {
                self.mtu = Some(u16::try_from(*v).map_err(|_| "mtu out of range")?)
            }
            ("downstreammtu", FieldVal::U64(v)) => {
                self.downstreammtu =
                    Some(u16::try_from(*v).map_err(|_| "downstreammtu out of range")?)
            }
            ("fec", FieldVal::Bool(v)) => self.fec = Some(*v),
            ("fec", FieldVal::Flag) => self.fec = Some(true),
            ("synlossy", FieldVal::Bool(v)) => self.synlossy = Some(*v),
            ("synlossy", FieldVal::Flag) => self.synlossy = Some(true),
            ("version", FieldVal::U64(v)) => {
                self.version = Some(u16::try_from(*v).map_err(|_| "version out of range")?)
            }
            ("cookiehash", FieldVal::Bytes(v)) => self.cookiehash = Some(v.clone()),
            ("bodyhex", FieldVal::Bytes(v)) => self.bodyhex = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
