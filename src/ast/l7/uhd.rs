//! Ettus USRP Hardware Driver (UHD Control) (`uhd`) Abstract Syntax Tree definitions.
//!
//! Standard: Ettus Research USRP UHD UDP Control Protocol (UDP 49152/49153). Layer: `L7` (`L7Udp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;
use core::net::{IpAddr, Ipv4Addr};

/// Ettus USRP Hardware Driver (UHD Control) (`uhd`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct UhdSpec {
    /// UHD control version (`version`, range/enum: `0..4294967295`).
    pub version: Option<u32>,
    /// Command/response ID (`id`, range/enum: `0..4294967295`).
    pub id: Option<u32>,
    /// Sequence number (`seqnum`, range/enum: `0..4294967295`).
    pub seqnum: Option<u32>,
    /// Optional IP address field (`ipaddr`, range/enum: `IPv4`).
    pub ipaddr: Option<Ipv4Addr>,
    /// Register/I2C/SPI control bytes (`data`, range/enum: `bytes`).
    pub data: Option<Vec<u8>>,
}

impl<'a> UhdSpec {
    /// Applies a single parsed `uhd` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("version", FieldVal::U64(v)) => {
                self.version = Some(u32::try_from(*v).map_err(|_| "version out of range")?);
            }
            ("id", FieldVal::U64(v)) => {
                self.id = Some(u32::try_from(*v).map_err(|_| "id out of range")?);
            }
            ("seqnum", FieldVal::U64(v)) => {
                self.seqnum = Some(u32::try_from(*v).map_err(|_| "seqnum out of range")?);
            }
            ("ipaddr", FieldVal::Ip(IpAddr::V4(v))) => self.ipaddr = Some(*v),
            ("data", FieldVal::Bytes(v)) => self.data = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
