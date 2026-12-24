//! Semtech LoRaWAN UDP Packet Forwarder (GWMP v2) (`lorapktfwd`) Abstract Syntax Tree definitions.
//!
//! Standard: Semtech GWMP v2 Spec (<https://github.com/Lora-net/packet_forwarder/blob/master/PROTOCOL.TXT>). Layer: `L7` (`L7Udp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// Semtech LoRaWAN UDP Packet Forwarder (GWMP v2) (`lorapktfwd`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct LorapktfwdSpec<'a> {
    /// GWMP protocol version (`protover`, range/enum: `1..=2`).
    pub protover: Option<u8>,
    /// Random request/ACK correlation token (`token`, range/enum: `0..=65535`).
    pub token: Option<u16>,
    /// 0=PUSH_DATA, 1=PUSH_ACK, 2=PULL_DATA, 3=PULL_RESP, 4=PULL_ACK, 5=TX_ACK (`ident`, range/enum: `0..=5`).
    pub ident: Option<u8>,
    /// Gateway 64-bit EUI (omitted on PUSH_ACK/PULL_ACK) (`gweui`, range/enum: `8 bytes`).
    pub gweui: Option<Vec<u8>>,
    /// JSON payload (rxpk/txpk/stat) (`jsondata`, range/enum: `JSON`).
    pub jsondata: Option<&'a str>,
}

impl<'a> LorapktfwdSpec<'a> {
    /// Applies a single parsed `lorapktfwd` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("protover", FieldVal::U64(v)) => {
                self.protover = Some(u8::try_from(*v).map_err(|_| "protover out of range")?);
            }
            ("token", FieldVal::U64(v)) => {
                self.token = Some(u16::try_from(*v).map_err(|_| "token out of range")?);
            }
            ("ident", FieldVal::U64(v)) => {
                self.ident = Some(u8::try_from(*v).map_err(|_| "ident out of range")?);
            }
            ("gweui", FieldVal::Bytes(v)) => self.gweui = Some(v.clone()),
            ("jsondata", FieldVal::Str(v)) => self.jsondata = Some(*v),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
