//! 5G NR F1 Application Protocol (F1AP, 3GPP TS 38.473) Abstract Syntax Tree definitions.
//!
//! This module defines [`F1apSpec`], the zero-copy AST representation of an ITU-T X.691 APER
//! `F1AP-PDU` signaling message transported over SCTP port `38472` (PPID `62`). F1AP links a
//! 5G gNB-CU and gNB-DU across disaggregated Open RAN deployments for interface setup
//! (`F1SetupRequest`, `F1SetupResponse`), configuration updates (`GNBDUConfigurationUpdate`),
//! and resets (`Reset`) while avoiding uninitialized RRC container traps.

/// 5G NR F1 Application Protocol (F1AP, 3GPP TS 38.473) specification.
///
/// Syntax mapping: `f1ap [f1setupreq | f1setupresp | reset | gnbduconfigupd] [transid <u8>] [gnbduid <u64>] [gnbduname <str>]`
#[doc(alias = "f1ap")]
#[doc(alias = "3GPP TS 38.473")]
#[doc(alias = "38472")]
#[doc(alias = "f1setupreq")]
#[doc(alias = "f1setupresp")]
#[doc(alias = "reset")]
#[doc(alias = "gnbduconfigupd")]
#[doc(alias = "transid")]
#[doc(alias = "gnbduid")]
#[doc(alias = "gnbduname")]
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct F1apSpec<'a> {
    /// Emit `F1SetupRequest` (`InitiatingMessage`, `procedureCode = 1`, zero-arg default).
    pub is_f1_setup_req: bool,
    /// Emit `F1SetupResponse` (`SuccessfulOutcome`, `procedureCode = 1`).
    pub is_f1_setup_resp: bool,
    /// Emit `Reset` (`InitiatingMessage`, `procedureCode = 0`).
    pub is_reset: bool,
    /// Emit `GNBDUConfigurationUpdate` (`InitiatingMessage`, `procedureCode = 3`).
    pub is_gnb_du_config_upd: bool,
    /// Optional 8-bit `TransactionID` (`0..=255`, default `1`).
    pub trans_id: Option<u8>,
    /// Optional 36-bit `gNB-DU-ID` integer carried in `F1SetupRequest` (`gnbduid <u64>`).
    pub gnb_du_id: Option<u64>,
    /// Optional `gNB-DU-Name` or `gNB-CU-Name` `PrintableString` (`gnbduname <str>`).
    pub gnb_du_name: Option<&'a str>,
}
