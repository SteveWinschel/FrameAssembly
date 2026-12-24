//! 6LoWPAN over ZEPv2 / IEEE 802.15.4 (`sixlowpan`) Abstract Syntax Tree definitions.
//!
//! Standard: RFC 4944 / RFC 6282. Layer: `L7` (`L7Udp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;
use core::net::{IpAddr, Ipv6Addr};

/// 6LoWPAN over ZEPv2 / IEEE 802.15.4 (`sixlowpan`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SixlowpanSpec {
    /// 802.15.4 RF channel (`channel`, range/enum: `11..26`).
    pub channel: Option<u8>,
    /// PAN ID (`panid`, range/enum: `0..65535`).
    pub panid: Option<u16>,
    /// 6LoWPAN dispatch byte (0x41=IPv6) (`dispatch`, range/enum: `0..255`).
    pub dispatch: Option<u8>,
    /// IPv6 hop limit (`hoplimit`, range/enum: `0..255`).
    pub hoplimit: Option<u8>,
    /// Source IPv6 address (`srcv6`, range/enum: `IPv6`).
    pub srcv6: Option<Ipv6Addr>,
    /// Destination IPv6 address (`dstv6`, range/enum: `IPv6`).
    pub dstv6: Option<Ipv6Addr>,
    /// Inner payload bytes (`innerdata`, range/enum: `0..80B`).
    pub innerdata: Option<Vec<u8>>,
}

impl<'a> SixlowpanSpec {
    /// Applies a single parsed `sixlowpan` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("channel", FieldVal::U64(v)) => {
                self.channel = Some(u8::try_from(*v).map_err(|_| "channel out of range")?);
            }
            ("panid", FieldVal::U64(v)) => {
                self.panid = Some(u16::try_from(*v).map_err(|_| "panid out of range")?);
            }
            ("dispatch", FieldVal::U64(v)) => {
                self.dispatch = Some(u8::try_from(*v).map_err(|_| "dispatch out of range")?);
            }
            ("hoplimit", FieldVal::U64(v)) => {
                self.hoplimit = Some(u8::try_from(*v).map_err(|_| "hoplimit out of range")?);
            }
            ("srcv6", FieldVal::Ip(IpAddr::V6(v))) => self.srcv6 = Some(*v),
            ("dstv6", FieldVal::Ip(IpAddr::V6(v))) => self.dstv6 = Some(*v),
            ("innerdata", FieldVal::Bytes(v)) => self.innerdata = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
