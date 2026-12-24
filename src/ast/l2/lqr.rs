//! PPP Link Quality Report (`lqr`) Abstract Syntax Tree definitions.
//!
//! Standard: RFC 1989. Layer: `L2` (`L2MacOnly`).

use crate::ast::field_bag::FieldVal;

/// PPP Link Quality Report (`lqr`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct LqrSpec {
    /// PPPoE Session ID (`sessionid`, range/enum: `0..65535`).
    pub sessionid: Option<u16>,
    /// Magic-Number (`magicnum`, range/enum: `0..4294967295`).
    pub magicnum: Option<u32>,
    /// LastOutLQRs counter (`lastoutlqrs`, range/enum: `0..4294967295`).
    pub lastoutlqrs: Option<u32>,
    /// LastOutPackets (`lastoutpkts`, range/enum: `0..4294967295`).
    pub lastoutpkts: Option<u32>,
    /// LastOutOctets (`lastoutocts`, range/enum: `0..4294967295`).
    pub lastoutocts: Option<u32>,
    /// PeerInLQRs (`peerinlqrs`, range/enum: `0..4294967295`).
    pub peerinlqrs: Option<u32>,
    /// PeerInPackets (`peerinpkts`, range/enum: `0..4294967295`).
    pub peerinpkts: Option<u32>,
    /// PeerInDiscards (`peerindisc`, range/enum: `0..4294967295`).
    pub peerindisc: Option<u32>,
    /// PeerInErrors (`peerinerrs`, range/enum: `0..4294967295`).
    pub peerinerrs: Option<u32>,
    /// PeerInOctets (`peerinocts`, range/enum: `0..4294967295`).
    pub peerinocts: Option<u32>,
    /// PeerOutPackets (`peeroutpkts`, range/enum: `0..4294967295`).
    pub peeroutpkts: Option<u32>,
    /// PeerOutOctets (`peeroutocts`, range/enum: `0..4294967295`).
    pub peeroutocts: Option<u32>,
}

impl<'a> LqrSpec {
    /// Applies a single parsed `lqr` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("sessionid", FieldVal::U64(v)) => {
                self.sessionid = Some(u16::try_from(*v).map_err(|_| "sessionid out of range")?);
            }
            ("magicnum", FieldVal::U64(v)) => {
                self.magicnum = Some(u32::try_from(*v).map_err(|_| "magicnum out of range")?);
            }
            ("lastoutlqrs", FieldVal::U64(v)) => {
                self.lastoutlqrs = Some(u32::try_from(*v).map_err(|_| "lastoutlqrs out of range")?);
            }
            ("lastoutpkts", FieldVal::U64(v)) => {
                self.lastoutpkts = Some(u32::try_from(*v).map_err(|_| "lastoutpkts out of range")?);
            }
            ("lastoutocts", FieldVal::U64(v)) => {
                self.lastoutocts = Some(u32::try_from(*v).map_err(|_| "lastoutocts out of range")?);
            }
            ("peerinlqrs", FieldVal::U64(v)) => {
                self.peerinlqrs = Some(u32::try_from(*v).map_err(|_| "peerinlqrs out of range")?);
            }
            ("peerinpkts", FieldVal::U64(v)) => {
                self.peerinpkts = Some(u32::try_from(*v).map_err(|_| "peerinpkts out of range")?);
            }
            ("peerindisc", FieldVal::U64(v)) => {
                self.peerindisc = Some(u32::try_from(*v).map_err(|_| "peerindisc out of range")?);
            }
            ("peerinerrs", FieldVal::U64(v)) => {
                self.peerinerrs = Some(u32::try_from(*v).map_err(|_| "peerinerrs out of range")?);
            }
            ("peerinocts", FieldVal::U64(v)) => {
                self.peerinocts = Some(u32::try_from(*v).map_err(|_| "peerinocts out of range")?);
            }
            ("peeroutpkts", FieldVal::U64(v)) => {
                self.peeroutpkts = Some(u32::try_from(*v).map_err(|_| "peeroutpkts out of range")?);
            }
            ("peeroutocts", FieldVal::U64(v)) => {
                self.peeroutocts = Some(u32::try_from(*v).map_err(|_| "peeroutocts out of range")?);
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
