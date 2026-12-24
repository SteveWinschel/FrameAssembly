//! BitTorrent UDP Tracker Protocol (`bttracker`) Abstract Syntax Tree definitions.
//!
//! Standard: BEP 15 BitTorrent UDP Tracker Protocol. Layer: `L7` (`L7Udp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;
use core::net::IpAddr;

/// BitTorrent UDP Tracker Protocol (`bttracker`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct BttrackerSpec {
    /// Magic connection protocol ID (`protoid`, range/enum: `0..18446744073709551615`).
    pub protoid: Option<u64>,
    /// 0=connect, 1=announce, 2=scrape, 3=error (`action`, range/enum: `0..3`).
    pub action: Option<u32>,
    /// Random transaction ID (`txid`, range/enum: `0..4294967295`).
    pub txid: Option<u32>,
    /// Server-issued connection ID (`connid`, range/enum: `0..18446744073709551615`).
    pub connid: Option<u64>,
    /// Torrent 20-byte info_hash (`infohash`, range/enum: `20B`).
    pub infohash: Option<Vec<u8>>,
    /// Client 20-byte peer_id (`peerid`, range/enum: `20B`).
    pub peerid: Option<Vec<u8>>,
    /// Bytes downloaded (`downloaded`, range/enum: `0..18446744073709551615`).
    pub downloaded: Option<u64>,
    /// Bytes remaining (`left`, range/enum: `0..18446744073709551615`).
    pub left: Option<u64>,
    /// Bytes uploaded (`uploaded`, range/enum: `0..18446744073709551615`).
    pub uploaded: Option<u64>,
    /// 0=none, 1=completed, 2=started, 3=stopped (`event`, range/enum: `0..3`).
    pub event: Option<u32>,
    /// Client IP override (`peerip`, range/enum: `IPv4`).
    pub peerip: Option<IpAddr>,
    /// Unique client key (`peerkey`, range/enum: `0..4294967295`).
    pub peerkey: Option<u32>,
    /// Number of peers wanted (`numwant`, range/enum: `-1..2147483647`).
    pub numwant: Option<i32>,
    /// Peer listening port (`peerport`, range/enum: `0..65535`).
    pub peerport: Option<u16>,
}

impl<'a> BttrackerSpec {
    /// Applies a single parsed `bttracker` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("protoid", FieldVal::U64(v)) => self.protoid = Some(*v),
            ("action", FieldVal::U64(v)) => {
                self.action = Some(u32::try_from(*v).map_err(|_| "action out of range")?);
            }
            ("txid", FieldVal::U64(v)) => {
                self.txid = Some(u32::try_from(*v).map_err(|_| "txid out of range")?);
            }
            ("connid", FieldVal::U64(v)) => self.connid = Some(*v),
            ("infohash", FieldVal::Bytes(v)) => self.infohash = Some(v.clone()),
            ("peerid", FieldVal::Bytes(v)) => self.peerid = Some(v.clone()),
            ("downloaded", FieldVal::U64(v)) => self.downloaded = Some(*v),
            ("left", FieldVal::U64(v)) => self.left = Some(*v),
            ("uploaded", FieldVal::U64(v)) => self.uploaded = Some(*v),
            ("event", FieldVal::U64(v)) => {
                self.event = Some(u32::try_from(*v).map_err(|_| "event out of range")?);
            }
            ("peerip", FieldVal::Ip(v)) => self.peerip = Some(*v),
            ("peerkey", FieldVal::U64(v)) => {
                self.peerkey = Some(u32::try_from(*v).map_err(|_| "peerkey out of range")?);
            }
            ("numwant", FieldVal::I64(v)) => {
                self.numwant = Some(i32::try_from(*v).map_err(|_| "numwant out of range")?);
            }
            ("peerport", FieldVal::U64(v)) => {
                self.peerport = Some(u16::try_from(*v).map_err(|_| "peerport out of range")?);
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
