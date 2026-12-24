//! BitTorrent Mainline DHT Protocol (`btdht`) Abstract Syntax Tree definitions.
//!
//! Standard: BEP 5 BitTorrent Distributed Hash Table (Kademlia over UDP, bencode). Layer: `L7` (`L7Udp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// BitTorrent Mainline DHT Protocol (`btdht`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct BtdhtSpec<'a> {
    /// DHT message type (query/response/error) (`msgtype`, range/enum: `q|r|e`).
    pub msgtype: Option<&'a str>,
    /// Query method name (`query`, range/enum: `ping|find_node|get_peers|announce_peer`).
    pub query: Option<&'a str>,
    /// Transaction ID (`txid`, range/enum: `1..16B`).
    pub txid: Option<&'a str>,
    /// 20-byte Kademlia node ID (`nodeid`, range/enum: `20B`).
    pub nodeid: Option<&'a str>,
    /// find_node target ID (`target`, range/enum: `20B`).
    pub target: Option<Vec<u8>>,
    /// Torrent 20-byte info_hash (`infohash`, range/enum: `20B`).
    pub infohash: Option<Vec<u8>>,
    /// announce_peer opaque token (`token`, range/enum: `0..64B`).
    pub token: Option<&'a str>,
    /// Peer announce port (`port`, range/enum: `0..65535`).
    pub port: Option<u16>,
    /// Use UDP source port flag (`impliedport`, range/enum: `bool`).
    pub impliedport: Option<bool>,
    /// BEP 5 error code (`errcode`, range/enum: `201..204`).
    pub errcode: Option<u16>,
    /// BEP 5 error string (`errmsg`, range/enum: `0..255B`).
    pub errmsg: Option<&'a str>,
}

impl<'a> BtdhtSpec<'a> {
    /// Applies a single parsed `btdht` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("msgtype", FieldVal::Str(v)) => self.msgtype = Some(*v),
            ("query", FieldVal::Str(v)) => self.query = Some(*v),
            ("txid", FieldVal::Str(v)) => self.txid = Some(*v),
            ("nodeid", FieldVal::Str(v)) => self.nodeid = Some(*v),
            ("target", FieldVal::Bytes(v)) => self.target = Some(v.clone()),
            ("infohash", FieldVal::Bytes(v)) => self.infohash = Some(v.clone()),
            ("token", FieldVal::Str(v)) => self.token = Some(*v),
            ("port", FieldVal::U64(v)) => {
                self.port = Some(u16::try_from(*v).map_err(|_| "port out of range")?);
            }
            ("impliedport", FieldVal::Bool(v)) => self.impliedport = Some(*v),
            ("impliedport", FieldVal::Flag) => self.impliedport = Some(true),
            ("errcode", FieldVal::U64(v)) => {
                self.errcode = Some(u16::try_from(*v).map_err(|_| "errcode out of range")?);
            }
            ("errmsg", FieldVal::Str(v)) => self.errmsg = Some(*v),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
