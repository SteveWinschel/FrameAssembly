//! IPX-in-IP Encapsulation (`ipxinip`) Abstract Syntax Tree definitions.
//!
//! Standard: RFC 1234 / IANA 111. Layer: `L3` (`L3Raw`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// IPX-in-IP Encapsulation (`ipxinip`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct IpxinipSpec {
    /// IPX checksum (0xFFFF=disabled) (`checksum`, range/enum: `0..65535`).
    pub checksum: Option<u16>,
    /// Total IPX packet length (`ipxlen`, range/enum: `30..65535`).
    pub ipxlen: Option<u16>,
    /// Transport control hop count (`hops`, range/enum: `0..15`).
    pub hops: Option<u8>,
    /// IPX packet type (`pkttype`, range/enum: `0..255`).
    pub pkttype: Option<u8>,
    /// Destination IPX network (`dstnet`, range/enum: `0..4294967295`).
    pub dstnet: Option<u32>,
    /// Destination IPX node MAC (`dstnode`, range/enum: `6bytes`).
    pub dstnode: Option<Vec<u8>>,
    /// Destination IPX socket (`dstsock`, range/enum: `0..65535`).
    pub dstsock: Option<u16>,
    /// Source IPX network (`srcnet`, range/enum: `0..4294967295`).
    pub srcnet: Option<u32>,
    /// Source IPX node MAC (`srcnode`, range/enum: `6bytes`).
    pub srcnode: Option<Vec<u8>>,
    /// Source IPX socket (`srcsock`, range/enum: `0..65535`).
    pub srcsock: Option<u16>,
}

impl<'a> IpxinipSpec {
    /// Applies a single parsed `ipxinip` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("checksum", FieldVal::U64(v)) => {
                self.checksum = Some(u16::try_from(*v).map_err(|_| "checksum out of range")?);
            }
            ("ipxlen", FieldVal::U64(v)) => {
                self.ipxlen = Some(u16::try_from(*v).map_err(|_| "ipxlen out of range")?);
            }
            ("hops", FieldVal::U64(v)) => {
                self.hops = Some(u8::try_from(*v).map_err(|_| "hops out of range")?);
            }
            ("pkttype", FieldVal::U64(v)) => {
                self.pkttype = Some(u8::try_from(*v).map_err(|_| "pkttype out of range")?);
            }
            ("dstnet", FieldVal::U64(v)) => {
                self.dstnet = Some(u32::try_from(*v).map_err(|_| "dstnet out of range")?);
            }
            ("dstnode", FieldVal::Bytes(v)) => self.dstnode = Some(v.clone()),
            ("dstsock", FieldVal::U64(v)) => {
                self.dstsock = Some(u16::try_from(*v).map_err(|_| "dstsock out of range")?);
            }
            ("srcnet", FieldVal::U64(v)) => {
                self.srcnet = Some(u32::try_from(*v).map_err(|_| "srcnet out of range")?);
            }
            ("srcnode", FieldVal::Bytes(v)) => self.srcnode = Some(v.clone()),
            ("srcsock", FieldVal::U64(v)) => {
                self.srcsock = Some(u16::try_from(*v).map_err(|_| "srcsock out of range")?);
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
