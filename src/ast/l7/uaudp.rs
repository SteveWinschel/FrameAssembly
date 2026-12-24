//! Alcatel-Lucent Universal Alcatel over UDP (`uaudp`) Abstract Syntax Tree definitions.
//!
//! Standard: Alcatel-Lucent UA/UDP (UDP 32000/32512, Wireshark packet-uaudp.c). Layer: `L7` (`L7Udp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// Alcatel-Lucent Universal Alcatel over UDP (`uaudp`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct UaudpSpec {
    /// UA/UDP packet opcode (0=Keepalive, 4=UDP lost reinit) (`opcode`, range/enum: `0..15`).
    pub opcode: Option<u8>,
    /// UA/UDP version byte (`version`, range/enum: `0..255`).
    pub version: Option<u8>,
    /// Window size TLV value (`winsize`, range/enum: `0..65535`).
    pub winsize: Option<u16>,
    /// MTU TLV value (`mtu`, range/enum: `0..65535`).
    pub mtu: Option<u16>,
    /// QoS IP ToS TLV value (`qostos`, range/enum: `0..255`).
    pub qostos: Option<u8>,
    /// QoS 802.1Q VLAN ID TLV value (`qosvlid`, range/enum: `0..4095`).
    pub qosvlid: Option<u16>,
    /// QoS 802.1p priority TLV value (`qospri`, range/enum: `0..7`).
    pub qospri: Option<u8>,
    /// Additional UA/UDP TLV bytes (`data`, range/enum: `bytes`).
    pub data: Option<Vec<u8>>,
}

impl<'a> UaudpSpec {
    /// Applies a single parsed `uaudp` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("opcode", FieldVal::U64(v)) => {
                self.opcode = Some(u8::try_from(*v).map_err(|_| "opcode out of range")?);
            }
            ("version", FieldVal::U64(v)) => {
                self.version = Some(u8::try_from(*v).map_err(|_| "version out of range")?);
            }
            ("winsize", FieldVal::U64(v)) => {
                self.winsize = Some(u16::try_from(*v).map_err(|_| "winsize out of range")?);
            }
            ("mtu", FieldVal::U64(v)) => {
                self.mtu = Some(u16::try_from(*v).map_err(|_| "mtu out of range")?);
            }
            ("qostos", FieldVal::U64(v)) => {
                self.qostos = Some(u8::try_from(*v).map_err(|_| "qostos out of range")?);
            }
            ("qosvlid", FieldVal::U64(v)) => {
                self.qosvlid = Some(u16::try_from(*v).map_err(|_| "qosvlid out of range")?);
            }
            ("qospri", FieldVal::U64(v)) => {
                self.qospri = Some(u8::try_from(*v).map_err(|_| "qospri out of range")?);
            }
            ("data", FieldVal::Bytes(v)) => self.data = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
