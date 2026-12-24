//! Quake 1 Network Protocol (`quake`) Abstract Syntax Tree definitions.
//!
//! Standard: id Software Quake 1 NetQuake Protocol (UDP 26000). Layer: `L7` (`L7Udp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// Quake 1 Network Protocol (`quake`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct QuakeSpec<'a> {
    /// Control/data/reliable/EOM/ack flags word (0x8000=CONTROL) (`netflags`, range/enum: `0..65535`).
    pub netflags: Option<u16>,
    /// Set NETFLAG_CTL bit (0x8000) (`control`, range/enum: `bool`).
    pub control: bool,
    /// Set NETFLAG_RELIABLE bit (0x0001) (`reliable`, range/enum: `bool`).
    pub reliable: bool,
    /// Set NETFLAG_EOM bit (0x0010) (`eom`, range/enum: `bool`).
    pub eom: bool,
    /// Control message code (1=CONNECT, 2=SERVER_INFO, 3=PLAYER_INFO, 4=RULE_INFO, 0x81=ACCEPT, 0x82=REJECT) (`qcode`, range/enum: `1..6|0x81..0x85`).
    pub qcode: Option<u8>,
    /// Game name string (CONNECT) (`gamename`, range/enum: `utf8`).
    pub gamename: Option<&'a str>,
    /// Quake network protocol version (3) (`qver`, range/enum: `1..15`).
    pub qver: Option<u8>,
    /// Packet sequence number (non-control frames) (`qseq`, range/enum: `0..4294967295`).
    pub qseq: Option<u32>,
    /// Player slot index (PLAYER_INFO) (`playeridx`, range/enum: `0..16`).
    pub playeridx: Option<u8>,
    /// Server rule name (RULE_INFO) (`rulename`, range/enum: `utf8`).
    pub rulename: Option<&'a str>,
    /// Additional game command payload bytes (`bodyhex`, range/enum: `bytes`).
    pub bodyhex: Option<Vec<u8>>,
}

impl<'a> QuakeSpec<'a> {
    /// Applies a single parsed `quake` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("netflags", FieldVal::U64(v)) => {
                self.netflags = Some(u16::try_from(*v).map_err(|_| "netflags out of range")?)
            }
            ("control", FieldVal::Flag) => self.control = true,
            ("reliable", FieldVal::Flag) => self.reliable = true,
            ("eom", FieldVal::Flag) => self.eom = true,
            ("qcode", FieldVal::U64(v)) => {
                self.qcode = Some(u8::try_from(*v).map_err(|_| "qcode out of range")?)
            }
            ("gamename", FieldVal::Str(v)) => self.gamename = Some(*v),
            ("qver", FieldVal::U64(v)) => {
                self.qver = Some(u8::try_from(*v).map_err(|_| "qver out of range")?)
            }
            ("qseq", FieldVal::U64(v)) => {
                self.qseq = Some(u32::try_from(*v).map_err(|_| "qseq out of range")?)
            }
            ("playeridx", FieldVal::U64(v)) => {
                self.playeridx = Some(u8::try_from(*v).map_err(|_| "playeridx out of range")?)
            }
            ("rulename", FieldVal::Str(v)) => self.rulename = Some(*v),
            ("bodyhex", FieldVal::Bytes(v)) => self.bodyhex = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
