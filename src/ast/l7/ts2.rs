//! TeamSpeak 2 Voice Protocol (`ts2`) Abstract Syntax Tree definitions.
//!
//! Standard: TeamSpeak 2 Proprietary UDP Protocol (UDP 8767). Layer: `L7` (`L7Udp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// TeamSpeak 2 Voice Protocol (`ts2`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Ts2Spec<'a> {
    /// TS2 packet class magic (`pktclass`, range/enum: `0xf4be|0xf4bf`).
    pub pktclass: Option<u16>,
    /// TS2 command/voice packet type (1=ping, 3=login, 4=ack) (`pkttype`, range/enum: `0..0xffff`).
    pub pkttype: Option<u16>,
    /// Session private key header word (`privkey`, range/enum: `0..4294967295`).
    pub privkey: Option<u32>,
    /// Session public/client ID header word (`pubkey`, range/enum: `0..4294967295`).
    pub pubkey: Option<u32>,
    /// Packet sequence counter (`pktcnt`, range/enum: `0..4294967295`).
    pub pktcnt: Option<u32>,
    /// Voice codec index (`codec`, range/enum: `0..12`).
    pub codec: Option<u8>,
    /// Client OS/version string (login) (`clientver`, range/enum: `utf8`).
    pub clientver: Option<&'a str>,
    /// User nickname (login) (`nickname`, range/enum: `utf8`).
    pub nickname: Option<&'a str>,
    /// Account login name (`loginname`, range/enum: `utf8`).
    pub loginname: Option<&'a str>,
    /// Server/account password (`password`, range/enum: `utf8`).
    pub password: Option<&'a str>,
    /// Trailing voice/command payload (`bodyhex`, range/enum: `bytes`).
    pub bodyhex: Option<Vec<u8>>,
}

impl<'a> Ts2Spec<'a> {
    /// Applies a single parsed `ts2` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("pktclass", FieldVal::U64(v)) => {
                self.pktclass = Some(u16::try_from(*v).map_err(|_| "pktclass out of range")?)
            }
            ("pkttype", FieldVal::U64(v)) => {
                self.pkttype = Some(u16::try_from(*v).map_err(|_| "pkttype out of range")?)
            }
            ("privkey", FieldVal::U64(v)) => {
                self.privkey = Some(u32::try_from(*v).map_err(|_| "privkey out of range")?)
            }
            ("pubkey", FieldVal::U64(v)) => {
                self.pubkey = Some(u32::try_from(*v).map_err(|_| "pubkey out of range")?)
            }
            ("pktcnt", FieldVal::U64(v)) => {
                self.pktcnt = Some(u32::try_from(*v).map_err(|_| "pktcnt out of range")?)
            }
            ("codec", FieldVal::U64(v)) => {
                self.codec = Some(u8::try_from(*v).map_err(|_| "codec out of range")?)
            }
            ("clientver", FieldVal::Str(v)) => self.clientver = Some(*v),
            ("nickname", FieldVal::Str(v)) => self.nickname = Some(*v),
            ("loginname", FieldVal::Str(v)) => self.loginname = Some(*v),
            ("password", FieldVal::Str(v)) => self.password = Some(*v),
            ("bodyhex", FieldVal::Bytes(v)) => self.bodyhex = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
