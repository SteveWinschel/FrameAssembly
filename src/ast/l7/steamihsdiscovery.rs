//! Steam In-Home Streaming Discovery Protocol (`steamihsdiscovery`) Abstract Syntax Tree definitions.
//!
//! Standard: Valve Steam Remote Play LAN Discovery Protocol (UDP 27036). Layer: `L7` (`L7Udp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// Steam In-Home Streaming Discovery Protocol (`steamihsdiscovery`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SteamihsdiscoverySpec<'a> {
    /// Steam IHS magic signature (`signature`, range/enum: `8-byte hex`).
    pub signature: Option<Vec<u8>>,
    /// Protobuf msg_type enum (0=ClientDiscovery, 1=ClientStatus, 3=StreamingRequest, 4=StreamingCancel, 5=StreamingResponse) (`msgtype`, range/enum: `0..10`).
    pub msgtype: Option<u32>,
    /// Unique Steam IHS client_id (`clientid`, range/enum: `0..18446744073709551615`).
    pub clientid: Option<u64>,
    /// Steam client instance_id (`instanceid`, range/enum: `0..4294967295`).
    pub instanceid: Option<u32>,
    /// Discovery sequence number (`seqnum`, range/enum: `0..4294967295`).
    pub seqnum: Option<u32>,
    /// ClientStatus hostname field (`hostname`, range/enum: `utf8`).
    pub hostname: Option<&'a str>,
    /// ClientStatus ostype/version string (`osname`, range/enum: `utf8`).
    pub osname: Option<&'a str>,
    /// Streaming TCP connect port (`connectport`, range/enum: `1..65535`).
    pub connectport: Option<u32>,
    /// Optional Steam64 user ID (`steamid`, range/enum: `0..18446744073709551615`).
    pub steamid: Option<u64>,
    /// Raw protobuf body override (`bodyhex`, range/enum: `bytes`).
    pub bodyhex: Option<Vec<u8>>,
}

impl<'a> SteamihsdiscoverySpec<'a> {
    /// Applies a single parsed `steamihsdiscovery` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("signature", FieldVal::Bytes(v)) => self.signature = Some(v.clone()),
            ("msgtype", FieldVal::U64(v)) => {
                self.msgtype = Some(u32::try_from(*v).map_err(|_| "msgtype out of range")?)
            }
            ("clientid", FieldVal::U64(v)) => self.clientid = Some(*v),
            ("instanceid", FieldVal::U64(v)) => {
                self.instanceid = Some(u32::try_from(*v).map_err(|_| "instanceid out of range")?)
            }
            ("seqnum", FieldVal::U64(v)) => {
                self.seqnum = Some(u32::try_from(*v).map_err(|_| "seqnum out of range")?)
            }
            ("hostname", FieldVal::Str(v)) => self.hostname = Some(*v),
            ("osname", FieldVal::Str(v)) => self.osname = Some(*v),
            ("connectport", FieldVal::U64(v)) => {
                self.connectport = Some(u32::try_from(*v).map_err(|_| "connectport out of range")?)
            }
            ("steamid", FieldVal::U64(v)) => self.steamid = Some(*v),
            ("bodyhex", FieldVal::Bytes(v)) => self.bodyhex = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
