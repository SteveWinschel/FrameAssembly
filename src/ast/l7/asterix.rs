//! EUROCONTROL ASTERIX (`asterix`) Layer 7 AST definitions.
//!
//! This module defines [`AsterixSpec`], the abstract syntax tree (AST) representation for
//! synthesizing EUROCONTROL ASTERIX (All Purpose Structured EUROCONTROL Surveillance Information
//! Exchange) data blocks over UDP or TCP port `8600`. Every field in [`AsterixSpec`] is optional
//! so bare `asterix` emits a valid 6-byte Category `048` Data Block containing Data Item `I048/010`
//! (`SAC = 1`, `SIC = 2`) with `be_u16(b, 1) == b.len()`, while `cat`, `sac`, and `sic` override
//! the ASTERIX category and radar source identification octets.
//!
//! Canonical `.frasm` syntax:
//! `a -> b asterix [cat <u8>] [sac <u8>] [sic <u8>]`

/// EUROCONTROL ASTERIX (`asterix`, UDP/TCP `8600`) air traffic surveillance specification.
///
/// Syntax mapping: `asterix [cat <u8>] [sac <u8>] [sic <u8>]`
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[doc(alias = "asterix")]
#[doc(alias = "eurocontrol")]
#[doc(alias = "cat048")]
#[doc(alias = "8600")]
#[doc(alias = "cat")]
#[doc(alias = "sac")]
#[doc(alias = "sic")]
pub struct AsterixSpec {
    /// 8-bit ASTERIX Category number (`cat <u8>`, default `48`).
    pub cat: Option<u8>,
    /// System Area Code byte inside Data Item `010` (`sac <u8>`, default `1`).
    pub sac: Option<u8>,
    /// System Identification Code byte inside Data Item `010` (`sic <u8>`, default `2`).
    pub sic: Option<u8>,
}
