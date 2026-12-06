//! ZigBee Encapsulation Protocol v2 (ZEPv2) Abstract Syntax Tree definitions.
//!
//! This module defines [`ZepSpec`], the AST representation of a Wireshark/IEEE 802.15.4
//! ZigBee Encapsulation Protocol v2 UDP frame targeting port `17754`. ZEPv2 opens with the ASCII
//! `"EX"` signature and version byte `0x02`, emitting either a 32-byte `Data` (`type = 1`) header
//! wrapping an IEEE 802.15.4 frame with ITU-T CRC-16 FCS or an 8-byte `Ack` (`type = 2`) packet.

/// ZigBee Encapsulation Protocol v2 (ZEPv2) specification.
///
/// Syntax mapping: `zep [ack] [channel <u8>] [deviceid <u16>] [lqi <u8>] [seqnum <u32>] [panid <u16>]`
#[doc(alias = "zep")]
#[doc(alias = "ZEPv2")]
#[doc(alias = "IEEE 802.15.4")]
#[doc(alias = "17754")]
#[doc(alias = "ack")]
#[doc(alias = "channel")]
#[doc(alias = "deviceid")]
#[doc(alias = "lqi")]
#[doc(alias = "seqnum")]
#[doc(alias = "panid")]
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ZepSpec {
    /// Emit ZEPv2 8-byte `Ack` (`type = 2`) instead of a `Data` (`type = 1`) packet.
    pub is_ack: bool,
    /// Optional IEEE 802.15.4 radio channel ID (`11..=26`, default `11`).
    pub channel: Option<u8>,
    /// Optional 16-bit capture probe Device ID (`default 1`).
    pub device_id: Option<u16>,
    /// Optional Link Quality Indicator byte (`default 200`).
    pub lqi: Option<u8>,
    /// Optional 32-bit ZEP sequence number (`default 1`).
    pub seq_num: Option<u32>,
    /// Optional 16-bit IEEE 802.15.4 Destination PAN ID (`default 0x1234`).
    pub pan_id: Option<u16>,
}
