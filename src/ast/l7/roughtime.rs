//! Roughtime Cryptographic Time Synchronization (`roughtime`) Abstract Syntax Tree definitions.
//!
//! Standard: IETF draft-ietf-ntp-roughtime (UDP 2002-2003). Layer: `L7` (`L7Udp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// Roughtime Cryptographic Time Synchronization (`roughtime`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RoughtimeSpec<'a> {
    /// Use IETF draft ROUGHTIM header framing (default) (`ietf`, range/enum: `bool`).
    pub ietf: bool,
    /// Use legacy Google raw num_tags framing without ROUGHTIM magic (`legacy`, range/enum: `bool`).
    pub legacy: bool,
    /// Client anti-replay NONC tag bytes (`nonce`, range/enum: `32 or 64 byte hex`).
    pub nonce: Option<Vec<u8>>,
    /// Optional PAD\xff amplification-protection padding length (`padlen`, range/enum: `0..1024`).
    pub padlen: Option<u32>,
    /// Comma-separated VER integers (e.g., 1,2147483659) (`verlist`, range/enum: `utf8`).
    pub verlist: Option<&'a str>,
    /// Optional SRV server public key hash tag (`srvhash`, range/enum: `32-byte hex`).
    pub srvhash: Option<Vec<u8>>,
    /// Explicit override for map tag count (`numtags`, range/enum: `1..16`).
    pub numtags: Option<u32>,
    /// Server SREP midpoint timestamp (seconds/us) (`midpoint`, range/enum: `0..18446744073709551615`).
    pub midpoint: Option<u64>,
    /// Server SREP uncertainty radius (`radius`, range/enum: `0..4294967295`).
    pub radius: Option<u32>,
    /// Merkle tree ROOT hash (`roothex`, range/enum: `32-byte hex`).
    pub roothex: Option<Vec<u8>>,
    /// Ed25519 SIG signature bytes (`sighex`, range/enum: `64-byte hex`).
    pub sighex: Option<Vec<u8>>,
    /// Server CERT delegation blob (`certhex`, range/enum: `bytes`).
    pub certhex: Option<Vec<u8>>,
}

impl<'a> RoughtimeSpec<'a> {
    /// Applies a single parsed `roughtime` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("ietf", FieldVal::Flag) => self.ietf = true,
            ("legacy", FieldVal::Flag) => self.legacy = true,
            ("nonce", FieldVal::Bytes(v)) => self.nonce = Some(v.clone()),
            ("padlen", FieldVal::U64(v)) => {
                self.padlen = Some(u32::try_from(*v).map_err(|_| "padlen out of range")?)
            }
            ("verlist", FieldVal::Str(v)) => self.verlist = Some(*v),
            ("srvhash", FieldVal::Bytes(v)) => self.srvhash = Some(v.clone()),
            ("numtags", FieldVal::U64(v)) => {
                self.numtags = Some(u32::try_from(*v).map_err(|_| "numtags out of range")?)
            }
            ("midpoint", FieldVal::U64(v)) => self.midpoint = Some(*v),
            ("radius", FieldVal::U64(v)) => {
                self.radius = Some(u32::try_from(*v).map_err(|_| "radius out of range")?)
            }
            ("roothex", FieldVal::Bytes(v)) => self.roothex = Some(v.clone()),
            ("sighex", FieldVal::Bytes(v)) => self.sighex = Some(v.clone()),
            ("certhex", FieldVal::Bytes(v)) => self.certhex = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
