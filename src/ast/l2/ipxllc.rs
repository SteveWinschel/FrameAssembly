//! Novell IPX over IEEE 802.2 LLC (SAP 0xE0) (`ipxllc`) Abstract Syntax Tree definitions.
//!
//! Standard: Novell IPX 802.2 LLC (DSAP/SSAP 0xE0). Layer: `L2` (`L2MacOnly`).

use crate::ast::field_bag::FieldVal;

/// Novell IPX over IEEE 802.2 LLC (SAP 0xE0) (`ipxllc`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct IpxllcSpec {
    /// IPX checksum (0xFFFF=none) (`checksum`, range/enum: `0..65535`).
    pub checksum: Option<u16>,
    /// IPX packet length (`ipxlen`, range/enum: `30..65535`).
    pub ipxlen: Option<u16>,
    /// Transport control hops (`hops`, range/enum: `0..15`).
    pub hops: Option<u8>,
    /// IPX packet type (`pkttype`, range/enum: `0..255`).
    pub pkttype: Option<u8>,
    /// Destination IPX network (`dstnet`, range/enum: `0..4294967295`).
    pub dstnet: Option<u32>,
    /// Destination socket (`dstsock`, range/enum: `0..65535`).
    pub dstsock: Option<u16>,
    /// Source IPX network (`srcnet`, range/enum: `0..4294967295`).
    pub srcnet: Option<u32>,
    /// Source socket (`srcsock`, range/enum: `0..65535`).
    pub srcsock: Option<u16>,
}

impl<'a> IpxllcSpec {
    /// Applies a single parsed `ipxllc` modifier onto this specification.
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
            ("dstsock", FieldVal::U64(v)) => {
                self.dstsock = Some(u16::try_from(*v).map_err(|_| "dstsock out of range")?);
            }
            ("srcnet", FieldVal::U64(v)) => {
                self.srcnet = Some(u32::try_from(*v).map_err(|_| "srcnet out of range")?);
            }
            ("srcsock", FieldVal::U64(v)) => {
                self.srcsock = Some(u16::try_from(*v).map_err(|_| "srcsock out of range")?);
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
