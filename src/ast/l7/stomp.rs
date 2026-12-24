//! STOMP 1.2 Messaging Protocol (`stomp`) Abstract Syntax Tree definitions.
//!
//! Standard: STOMP 1.2 Specification (<https://stomp.github.io/stomp-specification-1.2.html>). Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;

/// STOMP 1.2 Messaging Protocol (`stomp`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct StompSpec<'a> {
    /// STOMP frame command (`command`, range/enum: `CONNECT|STOMP|CONNECTED|SEND|SUBSCRIBE|UNSUBSCRIBE|ACK|NACK|BEGIN|COMMIT|ABORT|DISCONNECT|MESSAGE|RECEIPT|ERROR`).
    pub command: Option<&'a str>,
    /// destination header (`destination`, range/enum: `UTF-8`).
    pub destination: Option<&'a str>,
    /// id header for SUBSCRIBE (`subid`, range/enum: `UTF-8`).
    pub subid: Option<&'a str>,
    /// ack header (`ackmode`, range/enum: `auto|client|client-individual`).
    pub ackmode: Option<&'a str>,
    /// message-id header (`msgid`, range/enum: `UTF-8`).
    pub msgid: Option<&'a str>,
    /// content-type header (`contenttype`, range/enum: `MIME`).
    pub contenttype: Option<&'a str>,
    /// accept-version header (`acceptver`, range/enum: `1.0|1.1|1.2`).
    pub acceptver: Option<&'a str>,
    /// host header (`hosthdr`, range/enum: `hostname`).
    pub hosthdr: Option<&'a str>,
    /// receipt header (`receipt`, range/enum: `UTF-8`).
    pub receipt: Option<&'a str>,
    /// Frame body before NUL (`body`, range/enum: `0..8192 bytes`).
    pub body: Option<&'a str>,
}

impl<'a> StompSpec<'a> {
    /// Applies a single parsed `stomp` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("command", FieldVal::Str(v)) => self.command = Some(*v),
            ("destination", FieldVal::Str(v)) => self.destination = Some(*v),
            ("subid", FieldVal::Str(v)) => self.subid = Some(*v),
            ("ackmode", FieldVal::Str(v)) => self.ackmode = Some(*v),
            ("msgid", FieldVal::Str(v)) => self.msgid = Some(*v),
            ("contenttype", FieldVal::Str(v)) => self.contenttype = Some(*v),
            ("acceptver", FieldVal::Str(v)) => self.acceptver = Some(*v),
            ("hosthdr", FieldVal::Str(v)) => self.hosthdr = Some(*v),
            ("receipt", FieldVal::Str(v)) => self.receipt = Some(*v),
            ("body", FieldVal::Str(v)) => self.body = Some(*v),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
