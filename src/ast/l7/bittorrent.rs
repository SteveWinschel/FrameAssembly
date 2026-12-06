//! BitTorrent Peer Wire Protocol (BEP 3) Layer 7 AST definitions.
//!
//! Defines the [`BittorrentSpec`] AST specification for BEP 3 peer-to-peer BitTorrent swarm
//! handshakes and length-prefixed peer wire control/data messages over TCP port `6881` by default.
//! Supports 68-byte protocol `handshake` messages (`\x13BitTorrent protocol` with 8 reserved zero
//! bytes, 20-byte `infohash`, and 20-byte `peerid`), 4-byte `keepalive` frames, state control PDUs
//! (`choke`, `unchoke`, `interested`), block-tracking and transfer PDUs (`have`, `request`, `piece`),
//! and zero-based `pieceindex` selection for block announcements and exchanges.
//!
//! Canonical `.frasm` syntax:
//! `p1 -> p2 bittorrent [handshake|keepalive|choke|unchoke|interested|have|request|piece] [infohash <hex>] [peerid <hex>] [pieceindex <u32>]`

/// BEP 3 BitTorrent Peer Wire Protocol (`bittorrent`) specification over TCP port `6881`.
///
/// Syntax mapping: `bittorrent [handshake|keepalive|choke|unchoke|interested|have|request|piece] [infohash <hex>] [peerid <hex>] [pieceindex <u32>]`
#[doc(alias = "bittorrent")]
#[doc(alias = "BitTorrent")]
#[doc(alias = "BEP 3")]
#[doc(alias = "BEP3")]
#[doc(alias = "handshake")]
#[doc(alias = "keepalive")]
#[doc(alias = "choke")]
#[doc(alias = "unchoke")]
#[doc(alias = "interested")]
#[doc(alias = "have")]
#[doc(alias = "request")]
#[doc(alias = "piece")]
#[doc(alias = "infohash")]
#[doc(alias = "peerid")]
#[doc(alias = "pieceindex")]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct BittorrentSpec<'a> {
    /// BitTorrent PDU type (`handshake`, `keepalive`, `choke`, `unchoke`, `interested`, `have`, `request`, or `piece`).
    pub msg_type: Option<&'a str>,
    /// 20-byte SHA-1 torrent info hash encoded as a hex string (default `0x11` repeated).
    pub info_hash: Option<&'a str>,
    /// 20-byte BitTorrent peer identifier encoded as a hex string (default `0x22` repeated).
    pub peer_id: Option<&'a str>,
    /// Zero-based piece index used in `have`, `request`, and `piece` messages (default `0`).
    pub piece_index: Option<u32>,
}
