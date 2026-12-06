//! Distributed Relational Database Architecture (IBM DRDA / DDM) Abstract Syntax Tree definitions.
//!
//! This module defines [`DrdaSpec`], the zero-copy AST representation of a DRDA Distributed Data
//! Management (DDM) frame transported over TCP port `446` (with reverse matching across `[446,
//! 50000]`). Each packet wraps a 6-byte `0xD0` DSS header (`length`, magic `0xD0`, `format`,
//! `correlid`), DDM command code point (`EXCSAT`, `EXCSATRD`, `ACCSEC`, `SECCHK`, `ACCRDB`),
//! and EBCDIC-encoded server/database parameters (`srvnam`, `rdbnam`).

/// Distributed Relational Database Architecture (DRDA / DDM) specification.
///
/// Syntax mapping: `drda [excsat | excsatrd | accsec | secchk | accrdb] [correlid <u16>] [srvnam <str>] [rdbnam <str>]`
#[doc(alias = "drda")]
#[doc(alias = "DDM")]
#[doc(alias = "Db2")]
#[doc(alias = "446")]
#[doc(alias = "excsat")]
#[doc(alias = "excsatrd")]
#[doc(alias = "accsec")]
#[doc(alias = "secchk")]
#[doc(alias = "accrdb")]
#[doc(alias = "correlid")]
#[doc(alias = "srvnam")]
#[doc(alias = "rdbnam")]
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DrdaSpec<'a> {
    /// Emit `EXCSAT` Exchange Server Attributes command (`0x1041`, zero-arg default).
    pub is_excsat: bool,
    /// Emit `EXCSATRD` Server Attributes Reply Data (`0x1443`).
    pub is_excsatrd: bool,
    /// Emit `ACCSEC` Access Security command (`0x106D`).
    pub is_accsec: bool,
    /// Emit `SECCHK` Security Check command (`0x106E`).
    pub is_secchk: bool,
    /// Emit `ACCRDB` Access Relational Database command (`0x2001`).
    pub is_accrdb: bool,
    /// Optional 16-bit DDM DSS `correlid` sequence tag (default `1`).
    pub correl_id: Option<u16>,
    /// Optional EBCDIC `SRVNAM` server name parameter (`0x116D`).
    pub srvnam: Option<&'a str>,
    /// Optional EBCDIC `RDBNAM` relational database name parameter (`0x2110`).
    pub rdbnam: Option<&'a str>,
}
