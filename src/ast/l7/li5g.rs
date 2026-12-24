//! ETSI 5G Lawful Interception (X2/X3) (`li5g`) Abstract Syntax Tree definitions.
//!
//! Standard: ETSI TS 103 221-2 (Internal Network Interface X2/X3 for 5G LI). Layer: `L7` (`L7DualTcpUdp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// ETSI 5G Lawful Interception (X2/X3) (`li5g`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Li5gSpec {
    /// X2/X3 protocol version (`version`, range/enum: `1..2`).
    pub version: Option<u16>,
    /// PDU type (1=X2 IRI, 2=X3 CC, 3=Keepalive, 4=KeepaliveAck) (`pdutype`, range/enum: `1..4`).
    pub pdutype: Option<u16>,
    /// Payload format identifier (`payloadfmt`, range/enum: `0..65535`).
    pub payloadfmt: Option<u16>,
    /// Payload direction (`direction`, range/enum: `0..5`).
    pub direction: Option<u16>,
    /// 128-bit UUID XID (`xid`, range/enum: `16 bytes`).
    pub xid: Option<Vec<u8>>,
    /// 64-bit Correlation ID (`cid`, range/enum: `0..18446744073709551615`).
    pub cid: Option<u64>,
    /// Optional sequence number attribute (`seqnum`, range/enum: `0..65535`).
    pub seqnum: Option<u16>,
    /// Optional Domain ID attribute (`domainid`, range/enum: `0..32 bytes`).
    pub domainid: Option<Vec<u8>>,
    /// Optional Network Function ID attribute (`nfid`, range/enum: `0..32 bytes`).
    pub nfid: Option<Vec<u8>>,
}

impl<'a> Li5gSpec {
    /// Applies a single parsed `li5g` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("version", FieldVal::U64(v)) => {
                self.version = Some(u16::try_from(*v).map_err(|_| "version out of range")?);
            }
            ("pdutype", FieldVal::U64(v)) => {
                self.pdutype = Some(u16::try_from(*v).map_err(|_| "pdutype out of range")?);
            }
            ("payloadfmt", FieldVal::U64(v)) => {
                self.payloadfmt = Some(u16::try_from(*v).map_err(|_| "payloadfmt out of range")?);
            }
            ("direction", FieldVal::U64(v)) => {
                self.direction = Some(u16::try_from(*v).map_err(|_| "direction out of range")?);
            }
            ("xid", FieldVal::Bytes(v)) => self.xid = Some(v.clone()),
            ("cid", FieldVal::U64(v)) => self.cid = Some(*v),
            ("seqnum", FieldVal::U64(v)) => {
                self.seqnum = Some(u16::try_from(*v).map_err(|_| "seqnum out of range")?);
            }
            ("domainid", FieldVal::Bytes(v)) => self.domainid = Some(v.clone()),
            ("nfid", FieldVal::Bytes(v)) => self.nfid = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
