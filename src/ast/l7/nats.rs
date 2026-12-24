//! NATS Client Protocol (`nats`) Abstract Syntax Tree definitions.
//!
//! Standard: NATS Protocol Specification (<https://docs.nats.io/reference/reference-protocols/nats-protocol>). Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;

/// NATS Client Protocol (`nats`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct NatsSpec<'a> {
    /// NATS protocol verb (`command`, range/enum: `INFO|CONNECT|PUB|HPUB|SUB|UNSUB|MSG|HMSG|PING|PONG|OK|ERR`).
    pub command: Option<&'a str>,
    /// NATS subject (`subject`, range/enum: `ASCII`).
    pub subject: Option<&'a str>,
    /// Optional reply-to inbox subject (`replyto`, range/enum: `ASCII`).
    pub replyto: Option<&'a str>,
    /// Optional SUB queue group (`queue`, range/enum: `ASCII`).
    pub queue: Option<&'a str>,
    /// Subscription ID (`sid`, range/enum: `ASCII`).
    pub sid: Option<&'a str>,
    /// Optional UNSUB max_msgs (`maxmsgs`, range/enum: `0..2^64-1`).
    pub maxmsgs: Option<u64>,
    /// INFO/CONNECT JSON object (`infojson`, range/enum: `JSON`).
    pub infojson: Option<&'a str>,
    /// PUB/MSG payload (`msgdata`, range/enum: `0..8192 bytes`).
    pub msgdata: Option<&'a str>,
}

impl<'a> NatsSpec<'a> {
    /// Applies a single parsed `nats` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("command", FieldVal::Str(v)) => self.command = Some(*v),
            ("subject", FieldVal::Str(v)) => self.subject = Some(*v),
            ("replyto", FieldVal::Str(v)) => self.replyto = Some(*v),
            ("queue", FieldVal::Str(v)) => self.queue = Some(*v),
            ("sid", FieldVal::Str(v)) => self.sid = Some(*v),
            ("maxmsgs", FieldVal::U64(v)) => self.maxmsgs = Some(*v),
            ("infojson", FieldVal::Str(v)) => self.infojson = Some(*v),
            ("msgdata", FieldVal::Str(v)) => self.msgdata = Some(*v),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
