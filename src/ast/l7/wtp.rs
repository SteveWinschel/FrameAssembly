//! WAP Wireless Transaction Protocol (`wtp`) Abstract Syntax Tree definitions.
//!
//! Standard: WAP-224-WTP. Layer: `L7` (`L7Udp`).

use crate::ast::field_bag::FieldVal;

/// WAP Wireless Transaction Protocol (`wtp`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct WtpSpec<'a> {
    /// PDU type 1 (Invoke) (`invoke`, range/enum: `bool`).
    pub invoke: bool,
    /// PDU type 2 (Result) (`result`, range/enum: `bool`).
    pub result: bool,
    /// PDU type 3 (Ack) (`ackpdu`, range/enum: `bool`).
    pub ackpdu: bool,
    /// PDU type 4 (Abort) (`abort`, range/enum: `bool`).
    pub abort: bool,
    /// Set CON bit (0x80) for TPIs (`continue`, range/enum: `bool`).
    pub r#continue: bool,
    /// Set GTR group trailer flag (`gtr`, range/enum: `bool`).
    pub gtr: bool,
    /// Set TTR transmission trailer flag (`ttr`, range/enum: `bool`).
    pub ttr: bool,
    /// Set RID retransmission flag (`rid`, range/enum: `bool`).
    pub rid: bool,
    /// 15-bit Transaction Identifier (`tid`, range/enum: `0..32767`).
    pub tid: Option<u16>,
    /// Transaction Class (0=unreliable, 1=reliable, 2=req/res) (`tcl`, range/enum: `0..2`).
    pub tcl: Option<u8>,
    /// URI for embedded WSP Get request (`wspuri`, range/enum: `ASCII`).
    pub wspuri: Option<&'a str>,
    /// Abort Reason octet when Abort PDU selected (`abortreason`, range/enum: `0..255`).
    pub abortreason: Option<u8>,
}

impl<'a> WtpSpec<'a> {
    /// Applies a single parsed `wtp` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("invoke", FieldVal::Flag) => self.invoke = true,
            ("result", FieldVal::Flag) => self.result = true,
            ("ackpdu", FieldVal::Flag) => self.ackpdu = true,
            ("abort", FieldVal::Flag) => self.abort = true,
            ("continue", FieldVal::Flag) => self.r#continue = true,
            ("gtr", FieldVal::Flag) => self.gtr = true,
            ("ttr", FieldVal::Flag) => self.ttr = true,
            ("rid", FieldVal::Flag) => self.rid = true,
            ("tid", FieldVal::U64(v)) => {
                self.tid = Some(u16::try_from(*v).map_err(|_| "tid out of range")?)
            }
            ("tcl", FieldVal::U64(v)) => {
                self.tcl = Some(u8::try_from(*v).map_err(|_| "tcl out of range")?)
            }
            ("wspuri", FieldVal::Str(v)) => self.wspuri = Some(*v),
            ("abortreason", FieldVal::U64(v)) => {
                self.abortreason = Some(u8::try_from(*v).map_err(|_| "abortreason out of range")?)
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
