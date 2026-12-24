//! MPLS OAM/pseudowire and IEEE 802.2 LLC dispatch for Layer 2 reverse dissectors.

use crate::reverse::ProtocolDissection;

/// Dissects MPLS-carried OAM/PW protocols and IEEE 802.2 LLC protocols.
///
/// Returns `(dissection, matched_mpls_raw)` so the caller clears `l2.mpls` / `l2.mpls_stack`
/// when an MPLS-carried protocol emits its own MPLS shim header.
pub(crate) fn dissect_mpls_and_llc(
    ethertype: u16,
    l2_payload: &[u8],
    mpls_raw: Option<&[u8]>,
    raw_llc_trimmed: Option<&[u8]>,
    raw_llc_padded: Option<&[u8]>,
) -> Option<(ProtocolDissection, bool)> {
    if let Some(mpls_raw) = mpls_raw {
        if let Some(d) = super::mplspmdlmdm::dissect_mplspmdlmdm(mpls_raw) {
            return Some((d, true));
        }
        if let Some(d) = super::mplspmilmdm::dissect_mplspmilmdm(mpls_raw) {
            return Some((d, true));
        }
        if let Some(d) = super::mplspmdlm::dissect_mplspmdlm(mpls_raw) {
            return Some((d, true));
        }
        if let Some(d) = super::mplspmilm::dissect_mplspmilm(mpls_raw) {
            return Some((d, true));
        }
        if let Some(d) = super::mplspmdm::dissect_mplspmdm(mpls_raw) {
            return Some((d, true));
        }
        if let Some(d) = super::pwethcw::dissect_pwethcw(mpls_raw) {
            return Some((d, true));
        }
        if let Some(d) = super::mplsy1711::dissect_mplsy1711(mpls_raw) {
            return Some((d, true));
        }
        if let Some(d) = super::mplsmac::dissect_mplsmac(mpls_raw) {
            return Some((d, true));
        }
        if let Some(d) = super::mplsmcc::dissect_mplsmcc(mpls_raw) {
            return Some((d, true));
        }
        if let Some(d) = super::mplspsc::dissect_mplspsc(mpls_raw) {
            return Some((d, true));
        }
        if let Some(d) = super::mplstpfm::dissect_mplstpfm(mpls_raw) {
            return Some((d, true));
        }
        if let Some(d) = super::mplstplock::dissect_mplstplock(mpls_raw) {
            return Some((d, true));
        }
        if let Some(d) = super::pwethnocw::dissect_pwethnocw(mpls_raw) {
            return Some((d, true));
        }
        if let Some(d) = super::pwoam::dissect_pwoam(mpls_raw) {
            return Some((d, true));
        }
    }
    if ethertype <= 1500 {
        let trimmed = raw_llc_trimmed.unwrap_or(l2_payload);
        let padded = raw_llc_padded.unwrap_or(l2_payload);
        let try_llc = |f: fn(&[u8]) -> Option<ProtocolDissection>| {
            if padded.len() > trimmed.len()
                && let Some(d) = f(padded)
                && !d.tokens.contains(' ')
            {
                return Some(d);
            }
            f(trimmed).or_else(|| (padded.len() > trimmed.len()).then(|| f(padded)).flatten())
        };
        if let Some(d) = try_llc(super::netbiosllc::dissect_netbiosllc) {
            return Some((d, false));
        }
        if let Some(d) = try_llc(super::hpextllc::dissect_hpextllc) {
            return Some((d, false));
        }
        if let Some(d) = try_llc(super::ipxllc::dissect_ipxllc) {
            return Some((d, false));
        }
        if let Some(d) = try_llc(super::rplllc::dissect_rplllc) {
            return Some((d, false));
        }
        if let Some(d) = try_llc(super::snallc::dissect_snallc) {
            return Some((d, false));
        }
        if let Some(d) = try_llc(super::snap::dissect_snap) {
            return Some((d, false));
        }
        if let Some(d) = try_llc(super::vinesllc::dissect_vinesllc) {
            return Some((d, false));
        }
        if let Some(d) = try_llc(super::x25llc::dissect_x25llc) {
            return Some((d, false));
        }
    }
    None
}
