//! Open Charge Point Protocol (OCPP 1.6J/2.0.1) (`ocpp`) Abstract Syntax Tree definitions.
//!
//! Standard: Open Charge Alliance OCPP 1.6J / 2.0.1 (<https://openchargealliance.org/protocols/open-charge-point-protocol/>). Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;

/// Open Charge Point Protocol (OCPP 1.6J/2.0.1) (`ocpp`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct OcppSpec<'a> {
    /// OCPP-J subprotocol version (`ocppver`, range/enum: `1.6|2.0.1`).
    pub ocppver: Option<&'a str>,
    /// 2=CALL, 3=CALLRESULT, 4=CALLERROR (`msgtype`, range/enum: `2..=4`).
    pub msgtype: Option<u8>,
    /// Unique message correlation ID (`msguniqid`, range/enum: `1..36 bytes`).
    pub msguniqid: Option<&'a str>,
    /// OCPP RPC action name (`action`, range/enum: `ASCII`).
    pub action: Option<&'a str>,
    /// CALLERROR error code (`errcode`, range/enum: `ASCII`).
    pub errcode: Option<&'a str>,
    /// CALLERROR description (`errdesc`, range/enum: `UTF-8`).
    pub errdesc: Option<&'a str>,
    /// Charge point identifier (`chargebox`, range/enum: `UTF-8`).
    pub chargebox: Option<&'a str>,
    /// Connector/EVSE ID (`connectorid`, range/enum: `0..2^32-1`).
    pub connectorid: Option<u32>,
    /// RFID/authorization idTag (`idtag`, range/enum: `ASCII`).
    pub idtag: Option<&'a str>,
    /// JSON payload object (`jsonbody`, range/enum: `JSON`).
    pub jsonbody: Option<&'a str>,
}

impl<'a> OcppSpec<'a> {
    /// Applies a single parsed `ocpp` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("ocppver", FieldVal::Str(v)) => self.ocppver = Some(*v),
            ("msgtype", FieldVal::U64(v)) => {
                self.msgtype = Some(u8::try_from(*v).map_err(|_| "msgtype out of range")?);
            }
            ("msguniqid", FieldVal::Str(v)) => self.msguniqid = Some(*v),
            ("action", FieldVal::Str(v)) => self.action = Some(*v),
            ("errcode", FieldVal::Str(v)) => self.errcode = Some(*v),
            ("errdesc", FieldVal::Str(v)) => self.errdesc = Some(*v),
            ("chargebox", FieldVal::Str(v)) => self.chargebox = Some(*v),
            ("connectorid", FieldVal::U64(v)) => {
                self.connectorid = Some(u32::try_from(*v).map_err(|_| "connectorid out of range")?);
            }
            ("idtag", FieldVal::Str(v)) => self.idtag = Some(*v),
            ("jsonbody", FieldVal::Str(v)) => self.jsonbody = Some(*v),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
