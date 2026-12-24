//! Financial Information eXchange (FIX) (`fix`) Abstract Syntax Tree definitions.
//!
//! Standard: FIX Protocol 4.0-5.0SP2 (FIX Trading Community). Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;

/// Financial Information eXchange (FIX) (`fix`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct FixSpec<'a> {
    /// Tag 8 FIX protocol version string (`beginstring`, range/enum: `FIX.4.0|FIX.4.1|FIX.4.2|FIX.4.3|FIX.4.4|FIXT.1.1`).
    pub beginstring: Option<&'a str>,
    /// Tag 35 message type code (Logon=A, Heartbeat=0, NewOrderSingle=D, ExecutionReport=8) (`msgtype`, range/enum: `A|0|1|2|3|4|5|D|F|G|8|9|V|W|X`).
    pub msgtype: Option<&'a str>,
    /// Tag 34 session sequence number (`msgseqnum`, range/enum: `1..=4294967295`).
    pub msgseqnum: Option<u64>,
    /// Tag 49 SenderCompID firm identifier (`sendercomp`, range/enum: `1..64 ASCII chars`).
    pub sendercomp: Option<&'a str>,
    /// Tag 56 TargetCompID counterparty identifier (`targetcomp`, range/enum: `1..64 ASCII chars`).
    pub targetcomp: Option<&'a str>,
    /// Tag 52 UTCTimestamp (`sendingtime`, range/enum: `YYYYMMDD-HH:MM:SS(.sss)`).
    pub sendingtime: Option<&'a str>,
    /// Tag 98 Logon encryption method (0=None) (`encryptmethod`, range/enum: `0..=6`).
    pub encryptmethod: Option<u8>,
    /// Tag 108 HeartBtInt seconds (`heartbeat`, range/enum: `1..=86400`).
    pub heartbeat: Option<u32>,
    /// Tag 55 instrument ticker symbol (orders/quotes) (`symbol`, range/enum: `0..32 ASCII chars`).
    pub symbol: Option<&'a str>,
    /// Tag 54 order side (1=Buy, 2=Sell) (`side`, range/enum: `1..=9`).
    pub side: Option<u8>,
    /// Tag 38 order quantity (`orderqty`, range/enum: `0..=1000000000`).
    pub orderqty: Option<u64>,
    /// Tag 44 limit price (`price`, range/enum: `decimal ASCII string`).
    pub price: Option<&'a str>,
    /// Tag 11 client order identifier (`clordid`, range/enum: `0..64 ASCII chars`).
    pub clordid: Option<&'a str>,
    /// Emit intentionally corrupted Tag 10 trailer checksum (`badfixcsum`, range/enum: `true|false`).
    pub badfixcsum: Option<bool>,
}

impl<'a> FixSpec<'a> {
    /// Applies a single parsed `fix` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("beginstring", FieldVal::Str(v)) => self.beginstring = Some(*v),
            ("msgtype", FieldVal::Str(v)) => self.msgtype = Some(*v),
            ("msgseqnum", FieldVal::U64(v)) => self.msgseqnum = Some(*v),
            ("sendercomp", FieldVal::Str(v)) => self.sendercomp = Some(*v),
            ("targetcomp", FieldVal::Str(v)) => self.targetcomp = Some(*v),
            ("sendingtime", FieldVal::Str(v)) => self.sendingtime = Some(*v),
            ("encryptmethod", FieldVal::U64(v)) => {
                self.encryptmethod =
                    Some(u8::try_from(*v).map_err(|_| "encryptmethod out of range")?)
            }
            ("heartbeat", FieldVal::U64(v)) => {
                self.heartbeat = Some(u32::try_from(*v).map_err(|_| "heartbeat out of range")?)
            }
            ("symbol", FieldVal::Str(v)) => self.symbol = Some(*v),
            ("side", FieldVal::U64(v)) => {
                self.side = Some(u8::try_from(*v).map_err(|_| "side out of range")?)
            }
            ("orderqty", FieldVal::U64(v)) => self.orderqty = Some(*v),
            ("price", FieldVal::Str(v)) => self.price = Some(*v),
            ("clordid", FieldVal::Str(v)) => self.clordid = Some(*v),
            ("badfixcsum", FieldVal::Bool(v)) => self.badfixcsum = Some(*v),
            ("badfixcsum", FieldVal::Flag) => self.badfixcsum = Some(true),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
