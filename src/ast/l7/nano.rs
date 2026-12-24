//! Nano Cryptocurrency P2P Protocol (`nano`) Abstract Syntax Tree definitions.
//!
//! Standard: Nano Node Wire Protocol. Layer: `L7` (`L7DualTcpUdp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// Nano Cryptocurrency P2P Protocol (`nano`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct NanoSpec<'a> {
    /// Network magic byte (RC=prod, RB=beta, RT=test, RA=dev) (`network`, range/enum: `prod|beta|test|dev`).
    pub network: Option<&'a str>,
    /// Maximum supported protocol version (`vermax`, range/enum: `1..=255`).
    pub vermax: Option<u8>,
    /// Version used for this packet (`verusing`, range/enum: `1..=255`).
    pub verusing: Option<u8>,
    /// Minimum supported protocol version (`vermin`, range/enum: `1..=255`).
    pub vermin: Option<u8>,
    /// Message type byte (2=Keepalive) (`msgtype`, range/enum: `keepalive|publish|confirmreq|confirmack|bulkpull|bulkpush|telemetryreq|telemetryack|nodeidhs|u8`).
    pub msgtype: Option<&'a str>,
    /// 16-bit extensions bitfield (`extensions`, range/enum: `0..=65535`).
    pub extensions: Option<u16>,
    /// Fixed 8-peer slots in keepalive packet (`peercount`, range/enum: `8..=8`).
    pub peercount: Option<u8>,
    /// IPv6 peer address for slot 0 (`peerip`, range/enum: `IPv6`).
    pub peerip: Option<&'a str>,
    /// Peer port for slot 0 (`peerport`, range/enum: `0..=65535`).
    pub peerport: Option<u16>,
    /// Custom body bytes for non-keepalive types (`data`, range/enum: `0..=512 bytes`).
    pub data: Option<Vec<u8>>,
}

impl<'a> NanoSpec<'a> {
    /// Applies a single parsed `nano` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("network", FieldVal::Str(v)) => self.network = Some(*v),
            ("vermax", FieldVal::U64(v)) => {
                self.vermax = Some(u8::try_from(*v).map_err(|_| "vermax out of range")?)
            }
            ("verusing", FieldVal::U64(v)) => {
                self.verusing = Some(u8::try_from(*v).map_err(|_| "verusing out of range")?)
            }
            ("vermin", FieldVal::U64(v)) => {
                self.vermin = Some(u8::try_from(*v).map_err(|_| "vermin out of range")?)
            }
            ("msgtype", FieldVal::Str(v)) => self.msgtype = Some(*v),
            ("extensions", FieldVal::U64(v)) => {
                self.extensions = Some(u16::try_from(*v).map_err(|_| "extensions out of range")?)
            }
            ("peercount", FieldVal::U64(v)) => {
                self.peercount = Some(u8::try_from(*v).map_err(|_| "peercount out of range")?)
            }
            ("peerip", FieldVal::Str(v)) => self.peerip = Some(*v),
            ("peerport", FieldVal::U64(v)) => {
                self.peerport = Some(u16::try_from(*v).map_err(|_| "peerport out of range")?)
            }
            ("data", FieldVal::Bytes(v)) => self.data = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
