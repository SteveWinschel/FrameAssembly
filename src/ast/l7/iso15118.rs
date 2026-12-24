//! ISO 15118 V2GTP & SDP (`iso15118`) Abstract Syntax Tree definitions.
//!
//! Standard: ISO 15118-2:2014 §7.8 (<https://www.iso.org/standard/55366.html>). Layer: `L7` (`L7DualTcpUdp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;
use core::net::{IpAddr, Ipv6Addr};

/// ISO 15118 V2GTP & SDP (`iso15118`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Iso15118Spec {
    /// V2GTP protocol version (`v2gver`, range/enum: `1..=1`).
    pub v2gver: Option<u8>,
    /// Bitwise inverse of v2gver (`invver`, range/enum: `0..=255`).
    pub invver: Option<u8>,
    /// 0x8001=EXI, 0x9000=SDP Req, 0x9001=SDP Resp (`paytype`, range/enum: `0x8001..=0x9001`).
    pub paytype: Option<u16>,
    /// Length of payload after 8B header (`paylen`, range/enum: `0..2^32-1`).
    pub paylen: Option<u32>,
    /// 0x00=TLS, 0x10=No TLS (`secproto`, range/enum: `0x00|0x10`).
    pub secproto: Option<u8>,
    /// 0x00=TCP, 0x10=UDP (`transproto`, range/enum: `0x00|0x10`).
    pub transproto: Option<u8>,
    /// SECC IPv6 address in SDP response (0x9001) (`seccip`, range/enum: `IPv6`).
    pub seccip: Option<Ipv6Addr>,
    /// SECC TCP port in SDP response (`seccport`, range/enum: `1..=65535`).
    pub seccport: Option<u16>,
    /// EXI-encoded V2G message payload (`exidata`, range/enum: `0..4096 bytes`).
    pub exidata: Option<Vec<u8>>,
}

impl<'a> Iso15118Spec {
    /// Applies a single parsed `iso15118` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("v2gver", FieldVal::U64(v)) => {
                self.v2gver = Some(u8::try_from(*v).map_err(|_| "v2gver out of range")?);
            }
            ("invver", FieldVal::U64(v)) => {
                self.invver = Some(u8::try_from(*v).map_err(|_| "invver out of range")?);
            }
            ("paytype", FieldVal::U64(v)) => {
                self.paytype = Some(u16::try_from(*v).map_err(|_| "paytype out of range")?);
            }
            ("paylen", FieldVal::U64(v)) => {
                self.paylen = Some(u32::try_from(*v).map_err(|_| "paylen out of range")?);
            }
            ("secproto", FieldVal::U64(v)) => {
                self.secproto = Some(u8::try_from(*v).map_err(|_| "secproto out of range")?);
            }
            ("transproto", FieldVal::U64(v)) => {
                self.transproto = Some(u8::try_from(*v).map_err(|_| "transproto out of range")?);
            }
            ("seccip", FieldVal::Ip(IpAddr::V6(v))) => self.seccip = Some(*v),
            ("seccport", FieldVal::U64(v)) => {
                self.seccport = Some(u16::try_from(*v).map_err(|_| "seccport out of range")?);
            }
            ("exidata", FieldVal::Bytes(v)) => self.exidata = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
