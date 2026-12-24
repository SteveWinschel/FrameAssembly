//! RObust Header Compression (ROHC over Ethernet) (`rohc`) Abstract Syntax Tree definitions.
//!
//! Standard: RFC 3095 / RFC 5225 / IEEE EtherType 0x22F1. Layer: `L2` (`L2MacOnly`).

use crate::ast::field_bag::FieldVal;
use core::net::IpAddr;

/// RObust Header Compression (ROHC over Ethernet) (`rohc`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RohcSpec {
    /// ROHC packet type byte (0xFD=IR w/o D, 0xFC=IR w/ D, 0xF8=IR-DYN) (`pkttype`, range/enum: `0..255`).
    pub pkttype: Option<u8>,
    /// ROHC profile (0=Uncompressed, 1=RTP, 2=UDP, 4=IP, 6=TCP) (`profile`, range/enum: `0..255`).
    pub profile: Option<u8>,
    /// Context Identifier (`cid`, range/enum: `0..16383`).
    pub cid: Option<u16>,
    /// Use large CID encoding (`largecid`, range/enum: `bool`).
    pub largecid: Option<bool>,
    /// Emit Add-CID octet (0xE0..0xEF) (`addcid`, range/enum: `bool`).
    pub addcid: Option<bool>,
    /// ROHC header CRC byte (`crc`, range/enum: `0..255`).
    pub crc: Option<u8>,
    /// Shorthand for IR packet (`ir`, range/enum: `bool`).
    pub ir: Option<bool>,
    /// Shorthand for IR-DYN packet (`irdyn`, range/enum: `bool`).
    pub irdyn: Option<bool>,
    /// Inner uncompressed IPv4 source (`innersrcip`, range/enum: `IPv4`).
    pub innersrcip: Option<IpAddr>,
    /// Inner uncompressed IPv4 destination (`innerdstip`, range/enum: `IPv4`).
    pub innerdstip: Option<IpAddr>,
    /// Inner UDP source port (`innersport`, range/enum: `0..65535`).
    pub innersport: Option<u16>,
    /// Inner UDP destination port (`innerdport`, range/enum: `0..65535`).
    pub innerdport: Option<u16>,
}

impl<'a> RohcSpec {
    /// Applies a single parsed `rohc` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("pkttype", FieldVal::U64(v)) => {
                self.pkttype = Some(u8::try_from(*v).map_err(|_| "pkttype out of range")?)
            }
            ("profile", FieldVal::U64(v)) => {
                self.profile = Some(u8::try_from(*v).map_err(|_| "profile out of range")?)
            }
            ("cid", FieldVal::U64(v)) => {
                self.cid = Some(u16::try_from(*v).map_err(|_| "cid out of range")?)
            }
            ("largecid", FieldVal::Bool(v)) => self.largecid = Some(*v),
            ("largecid", FieldVal::Flag) => self.largecid = Some(true),
            ("addcid", FieldVal::Bool(v)) => self.addcid = Some(*v),
            ("addcid", FieldVal::Flag) => self.addcid = Some(true),
            ("crc", FieldVal::U64(v)) => {
                self.crc = Some(u8::try_from(*v).map_err(|_| "crc out of range")?)
            }
            ("ir", FieldVal::Bool(v)) => self.ir = Some(*v),
            ("ir", FieldVal::Flag) => self.ir = Some(true),
            ("irdyn", FieldVal::Bool(v)) => self.irdyn = Some(*v),
            ("irdyn", FieldVal::Flag) => self.irdyn = Some(true),
            ("innersrcip", FieldVal::Ip(v)) => self.innersrcip = Some(*v),
            ("innerdstip", FieldVal::Ip(v)) => self.innerdstip = Some(*v),
            ("innersport", FieldVal::U64(v)) => {
                self.innersport = Some(u16::try_from(*v).map_err(|_| "innersport out of range")?)
            }
            ("innerdport", FieldVal::U64(v)) => {
                self.innerdport = Some(u16::try_from(*v).map_err(|_| "innerdport out of range")?)
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
