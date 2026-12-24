//! EMI/UCP SMSC Protocol (`ucp`) Abstract Syntax Tree definitions.
//!
//! Standard: CMG/Logica EMI/UCP v4.x. Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;

/// EMI/UCP SMSC Protocol (`ucp`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct UcpSpec<'a> {
    /// 2-digit transaction reference number (`trn`, range/enum: `0..99`).
    pub trn: Option<u8>,
    /// Operation (O) or Result (R) (`optype`, range/enum: `O|R`).
    pub optype: Option<&'a str>,
    /// Operation type (01=CallInput, 31=Alert, 51=SubmitSM, 52=DeliverSM, 60=SessionMgmt) (`ot`, range/enum: `0..99`).
    pub ot: Option<u8>,
    /// Recipient Address Code (AdC) (`adc`, range/enum: `digits`).
    pub adc: Option<&'a str>,
    /// Originator Address Code (OAdC) (`oadc`, range/enum: `ASCII`).
    pub oadc: Option<&'a str>,
    /// Protocol Identifier (PID) (`pid`, range/enum: `4 digits`).
    pub pid: Option<&'a str>,
    /// Short message text body (MT=3) or hex payload (`msg`, range/enum: `ASCII/hex`).
    pub msg: Option<&'a str>,
    /// Emit Result ACK ('A') (`resack`, range/enum: `bool`).
    pub resack: bool,
    /// Emit Result NACK ('N') (`nack`, range/enum: `bool`).
    pub nack: bool,
    /// Error code on NACK result (`errcode`, range/enum: `0..99`).
    pub errcode: Option<u8>,
    /// Account username for OT=60 open session (`username`, range/enum: `ASCII`).
    pub username: Option<&'a str>,
    /// Hex-encoded password for OT=60 open session (`password`, range/enum: `ASCII`).
    pub password: Option<&'a str>,
}

impl<'a> UcpSpec<'a> {
    /// Applies a single parsed `ucp` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("trn", FieldVal::U64(v)) => {
                self.trn = Some(u8::try_from(*v).map_err(|_| "trn out of range")?)
            }
            ("optype", FieldVal::Str(v)) => self.optype = Some(*v),
            ("ot", FieldVal::U64(v)) => {
                self.ot = Some(u8::try_from(*v).map_err(|_| "ot out of range")?)
            }
            ("adc", FieldVal::Str(v)) => self.adc = Some(*v),
            ("oadc", FieldVal::Str(v)) => self.oadc = Some(*v),
            ("pid", FieldVal::Str(v)) => self.pid = Some(*v),
            ("msg", FieldVal::Str(v)) => self.msg = Some(*v),
            ("resack", FieldVal::Flag) => self.resack = true,
            ("nack", FieldVal::Flag) => self.nack = true,
            ("errcode", FieldVal::U64(v)) => {
                self.errcode = Some(u8::try_from(*v).map_err(|_| "errcode out of range")?)
            }
            ("username", FieldVal::Str(v)) => self.username = Some(*v),
            ("password", FieldVal::Str(v)) => self.password = Some(*v),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
