//! SGs Application Part (`sgsap`) Abstract Syntax Tree definitions.
//!
//! Standard: 3GPP TS 29.118. Layer: `L7` (`L7Sctp`).

use crate::ast::field_bag::FieldVal;

/// SGs Application Part (`sgsap`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SgsapSpec<'a> {
    /// Message type 0x1D (SGsAP-STATUS) (`status`, range/enum: `bool`).
    pub status: bool,
    /// Message type 0x01 (SGsAP-PAGING-REQUEST) (`pagingreq`, range/enum: `bool`).
    pub pagingreq: bool,
    /// Message type 0x02 (SGsAP-PAGING-REJECT) (`pagingrej`, range/enum: `bool`).
    pub pagingrej: bool,
    /// Message type 0x06 (SGsAP-SERVICE-REQUEST) (`servreq`, range/enum: `bool`).
    pub servreq: bool,
    /// Message type 0x09 (SGsAP-LOCATION-UPDATE-REQUEST) (`luareq`, range/enum: `bool`).
    pub luareq: bool,
    /// Message type 0x15 (SGsAP-RESET-INDICATION) (`resetind`, range/enum: `bool`).
    pub resetind: bool,
    /// Message type 0x16 (SGsAP-RESET-ACK) (`resetack`, range/enum: `bool`).
    pub resetack: bool,
    /// Message type 0x07 (SGsAP-DOWNLINK-UNITDATA) (`dlunitdata`, range/enum: `bool`).
    pub dlunitdata: bool,
    /// Message type 0x08 (SGsAP-UPLINK-UNITDATA) (`ulunitdata`, range/enum: `bool`).
    pub ulunitdata: bool,
    /// SGsAP message type octet (`msgtype`, range/enum: `0..255`).
    pub msgtype: Option<u8>,
    /// SGs Cause IE (0x08) value (`cause`, range/enum: `0..255`).
    pub cause: Option<u8>,
    /// Optional IMSI IE (0x01) TBCD-encoded (`imsi`, range/enum: `digits`).
    pub imsi: Option<&'a str>,
    /// Optional MME-Name IE (0x09) (`mmename`, range/enum: `FQDN`).
    pub mmename: Option<&'a str>,
    /// Optional VLR-Name IE (0x0A) (`vlrname`, range/enum: `FQDN`).
    pub vlrname: Option<&'a str>,
}

impl<'a> SgsapSpec<'a> {
    /// Applies a single parsed `sgsap` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("status", FieldVal::Flag) => self.status = true,
            ("pagingreq", FieldVal::Flag) => self.pagingreq = true,
            ("pagingrej", FieldVal::Flag) => self.pagingrej = true,
            ("servreq", FieldVal::Flag) => self.servreq = true,
            ("luareq", FieldVal::Flag) => self.luareq = true,
            ("resetind", FieldVal::Flag) => self.resetind = true,
            ("resetack", FieldVal::Flag) => self.resetack = true,
            ("dlunitdata", FieldVal::Flag) => self.dlunitdata = true,
            ("ulunitdata", FieldVal::Flag) => self.ulunitdata = true,
            ("msgtype", FieldVal::U64(v)) => {
                self.msgtype = Some(u8::try_from(*v).map_err(|_| "msgtype out of range")?)
            }
            ("cause", FieldVal::U64(v)) => {
                self.cause = Some(u8::try_from(*v).map_err(|_| "cause out of range")?)
            }
            ("imsi", FieldVal::Str(v)) => self.imsi = Some(*v),
            ("mmename", FieldVal::Str(v)) => self.mmename = Some(*v),
            ("vlrname", FieldVal::Str(v)) => self.vlrname = Some(*v),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
