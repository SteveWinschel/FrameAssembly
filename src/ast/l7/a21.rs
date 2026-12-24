//! 3GPP2 A21 Signaling (`a21`) Abstract Syntax Tree definitions.
//!
//! Standard: 3GPP2 A.S0008. Layer: `L7` (`L7Udp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// 3GPP2 A21 Signaling (`a21`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct A21Spec {
    /// Message type 0x01 (A21-1x Air Interface Signalling) (`airlink`, range/enum: `bool`).
    pub airlink: bool,
    /// Message type 0x02 (A21-Ack) (`a21ack`, range/enum: `bool`).
    pub a21ack: bool,
    /// Message type 0x03 (A21-Event Notification) (`eventnotif`, range/enum: `bool`).
    pub eventnotif: bool,
    /// A21 message type octet (`msgtype`, range/enum: `0..255`).
    pub msgtype: Option<u8>,
    /// A21 Correlation ID IE value (`corrid`, range/enum: `0..4294967295`).
    pub corrid: Option<u32>,
    /// Optional Mobile Node ID (IMSI) IE (`mnid`, range/enum: `hex bytes`).
    pub mnid: Option<Vec<u8>>,
    /// Optional Cause IE value (`cause`, range/enum: `0..255`).
    pub cause: Option<u8>,
    /// Event ID for A21-Event Notification (`eventid`, range/enum: `0..255`).
    pub eventid: Option<u8>,
    /// Optional Sector ID / Cell ID IE (`sectorid`, range/enum: `hex bytes`).
    pub sectorid: Option<Vec<u8>>,
    /// Optional Pilot PN offset IE (`pilotpn`, range/enum: `0..511`).
    pub pilotpn: Option<u16>,
    /// Optional 1x Service Option IE (`serviceopt`, range/enum: `0..65535`).
    pub serviceopt: Option<u16>,
    /// Optional trailing A21 TLV Information Elements (`ies`, range/enum: `hex bytes`).
    pub ies: Option<Vec<u8>>,
}

impl<'a> A21Spec {
    /// Applies a single parsed `a21` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("airlink", FieldVal::Flag) => self.airlink = true,
            ("a21ack", FieldVal::Flag) => self.a21ack = true,
            ("eventnotif", FieldVal::Flag) => self.eventnotif = true,
            ("msgtype", FieldVal::U64(v)) => {
                self.msgtype = Some(u8::try_from(*v).map_err(|_| "msgtype out of range")?)
            }
            ("corrid", FieldVal::U64(v)) => {
                self.corrid = Some(u32::try_from(*v).map_err(|_| "corrid out of range")?)
            }
            ("mnid", FieldVal::Bytes(v)) => self.mnid = Some(v.clone()),
            ("cause", FieldVal::U64(v)) => {
                self.cause = Some(u8::try_from(*v).map_err(|_| "cause out of range")?)
            }
            ("eventid", FieldVal::U64(v)) => {
                self.eventid = Some(u8::try_from(*v).map_err(|_| "eventid out of range")?)
            }
            ("sectorid", FieldVal::Bytes(v)) => self.sectorid = Some(v.clone()),
            ("pilotpn", FieldVal::U64(v)) => {
                self.pilotpn = Some(u16::try_from(*v).map_err(|_| "pilotpn out of range")?)
            }
            ("serviceopt", FieldVal::U64(v)) => {
                self.serviceopt = Some(u16::try_from(*v).map_err(|_| "serviceopt out of range")?)
            }
            ("ies", FieldVal::Bytes(v)) => self.ies = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
