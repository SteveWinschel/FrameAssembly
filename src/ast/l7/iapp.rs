//! IEEE 802.11F Inter-Access-Point Protocol (`iapp`) Abstract Syntax Tree definitions.
//!
//! Standard: IEEE 802.11F. Layer: `L7` (`L7Udp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// IEEE 802.11F Inter-Access-Point Protocol (`iapp`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct IappSpec {
    /// IAPP version octet (`version`, range/enum: `0..255`).
    pub version: Option<u8>,
    /// IAPP command/type (0=AnnounceReq, 1=AnnounceResp, 2=HandoverReq, 3=HandoverResp) (`cmd`, range/enum: `0..255`).
    pub cmd: Option<u8>,
    /// Type 0 (Announce Request) (`announcereq`, range/enum: `bool`).
    pub announcereq: bool,
    /// Type 1 (Announce Response) (`announceresp`, range/enum: `bool`).
    pub announceresp: bool,
    /// Type 2 (Handover Request) (`handoverreq`, range/enum: `bool`).
    pub handoverreq: bool,
    /// Type 3 (Handover Response) (`handoverresp`, range/enum: `bool`).
    pub handoverresp: bool,
    /// PDU identifier/sequence (`pduid`, range/enum: `0..65535`).
    pub pduid: Option<u16>,
    /// Optional Station MAC address (`stamac`, range/enum: `MAC`).
    pub stamac: Option<[u8; 6]>,
    /// Optional BSSID address (`bssid`, range/enum: `MAC`).
    pub bssid: Option<[u8; 6]>,
    /// Protocol data units TLV bytes (`pdus`, range/enum: `hex bytes`).
    pub pdus: Option<Vec<u8>>,
}

impl<'a> IappSpec {
    /// Applies a single parsed `iapp` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("version", FieldVal::U64(v)) => {
                self.version = Some(u8::try_from(*v).map_err(|_| "version out of range")?)
            }
            ("cmd", FieldVal::U64(v)) => {
                self.cmd = Some(u8::try_from(*v).map_err(|_| "cmd out of range")?)
            }
            ("announcereq", FieldVal::Flag) => self.announcereq = true,
            ("announceresp", FieldVal::Flag) => self.announceresp = true,
            ("handoverreq", FieldVal::Flag) => self.handoverreq = true,
            ("handoverresp", FieldVal::Flag) => self.handoverresp = true,
            ("pduid", FieldVal::U64(v)) => {
                self.pduid = Some(u16::try_from(*v).map_err(|_| "pduid out of range")?)
            }
            ("stamac", FieldVal::Mac(v)) => self.stamac = Some(*v),
            ("bssid", FieldVal::Mac(v)) => self.bssid = Some(*v),
            ("pdus", FieldVal::Bytes(v)) => self.pdus = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
