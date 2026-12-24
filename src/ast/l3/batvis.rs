//! B.A.T.M.A.N. Layer 3 Visualization (`batvis`) Abstract Syntax Tree definitions.
//!
//! Standard: draft-wunderlich-openmesh-manet-routing-00 VIS (UDP 4307). Layer: `L3` (`L3Udp`).

use crate::ast::field_bag::FieldVal;
use core::net::IpAddr;

/// B.A.T.M.A.N. Layer 3 Visualization (`batvis`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct BatvisSpec {
    /// Visualization originator IP (`senderip`, range/enum: `IPv4`).
    pub senderip: Option<IpAddr>,
    /// VIS packet version (`visver`, range/enum: `0..255`).
    pub visver: Option<u8>,
    /// Gateway capability flags (`gwflags`, range/enum: `0..255`).
    pub gwflags: Option<u8>,
    /// Maximum transmission quality (`tqmax`, range/enum: `0..255`).
    pub tqmax: Option<u8>,
    /// Neighbor entry type (`datatype`, range/enum: `0..255`).
    pub datatype: Option<u8>,
    /// Link transmission quality (`tqval`, range/enum: `0..255`).
    pub tqval: Option<u8>,
    /// HNA subnet prefix length (`netmask`, range/enum: `0..32`).
    pub netmask: Option<u8>,
    /// Neighbor or HNA IP address (`dataip`, range/enum: `IPv4`).
    pub dataip: Option<IpAddr>,
}

impl<'a> BatvisSpec {
    /// Applies a single parsed `batvis` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("senderip", FieldVal::Ip(v)) => self.senderip = Some(*v),
            ("visver", FieldVal::U64(v)) => {
                self.visver = Some(u8::try_from(*v).map_err(|_| "visver out of range")?);
            }
            ("gwflags", FieldVal::U64(v)) => {
                self.gwflags = Some(u8::try_from(*v).map_err(|_| "gwflags out of range")?);
            }
            ("tqmax", FieldVal::U64(v)) => {
                self.tqmax = Some(u8::try_from(*v).map_err(|_| "tqmax out of range")?);
            }
            ("datatype", FieldVal::U64(v)) => {
                self.datatype = Some(u8::try_from(*v).map_err(|_| "datatype out of range")?);
            }
            ("tqval", FieldVal::U64(v)) => {
                self.tqval = Some(u8::try_from(*v).map_err(|_| "tqval out of range")?);
            }
            ("netmask", FieldVal::U64(v)) => {
                self.netmask = Some(u8::try_from(*v).map_err(|_| "netmask out of range")?);
            }
            ("dataip", FieldVal::Ip(v)) => self.dataip = Some(*v),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
