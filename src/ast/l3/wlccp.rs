//! Cisco Wireless LAN Context Control Protocol (WLCCP) (`wlccp`) Abstract Syntax Tree definitions.
//!
//! Standard: Cisco WLCCP (UDP 2887). Layer: `L3` (`L3Udp`).

use crate::ast::field_bag::FieldVal;

/// Cisco Wireless LAN Context Control Protocol (WLCCP) (`wlccp`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct WlccpSpec {
    /// WLCCP version byte (0xC1) (`version`, range/enum: `0..255`).
    pub version: Option<u8>,
    /// Message type (`msgtype`, range/enum: `0..255`).
    pub msgtype: Option<u8>,
    /// Header flags (`flags`, range/enum: `0..255`).
    pub flags: Option<u8>,
    /// Packet length (`length`, range/enum: `4..65535`).
    pub length: Option<u16>,
    /// Sequence number (`seqno`, range/enum: `0..65535`).
    pub seqno: Option<u16>,
    /// Source bridge/AP MAC (`srcaddr`, range/enum: `MAC`).
    pub srcaddr: Option<[u8; 6]>,
    /// Destination controller MAC (`dstaddr`, range/enum: `MAC`).
    pub dstaddr: Option<[u8; 6]>,
    /// Hop count (`hopcount`, range/enum: `0..255`).
    pub hopcount: Option<u8>,
    /// WDS priority (`priority`, range/enum: `0..255`).
    pub priority: Option<u8>,
    /// Registration age (`age`, range/enum: `0..65535`).
    pub age: Option<u16>,
}

impl<'a> WlccpSpec {
    /// Applies a single parsed `wlccp` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("version", FieldVal::U64(v)) => {
                self.version = Some(u8::try_from(*v).map_err(|_| "version out of range")?)
            }
            ("msgtype", FieldVal::U64(v)) => {
                self.msgtype = Some(u8::try_from(*v).map_err(|_| "msgtype out of range")?)
            }
            ("flags", FieldVal::U64(v)) => {
                self.flags = Some(u8::try_from(*v).map_err(|_| "flags out of range")?)
            }
            ("length", FieldVal::U64(v)) => {
                self.length = Some(u16::try_from(*v).map_err(|_| "length out of range")?)
            }
            ("seqno", FieldVal::U64(v)) => {
                self.seqno = Some(u16::try_from(*v).map_err(|_| "seqno out of range")?)
            }
            ("srcaddr", FieldVal::Mac(v)) => self.srcaddr = Some(*v),
            ("dstaddr", FieldVal::Mac(v)) => self.dstaddr = Some(*v),
            ("hopcount", FieldVal::U64(v)) => {
                self.hopcount = Some(u8::try_from(*v).map_err(|_| "hopcount out of range")?)
            }
            ("priority", FieldVal::U64(v)) => {
                self.priority = Some(u8::try_from(*v).map_err(|_| "priority out of range")?)
            }
            ("age", FieldVal::U64(v)) => {
                self.age = Some(u16::try_from(*v).map_err(|_| "age out of range")?)
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
