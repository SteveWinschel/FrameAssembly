//! Stratum v1 Mining JSON-RPC (`stratumv1`) reverse decompiler.
//!
//! Standard: Stratum v1 Protocol Spec (<https://en.bitcoin.it/wiki/Stratum_mining_protocol>).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::{ProtocolDissection, push_if, push_str_if};

/// Attempts to dissect a `stratumv1` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_stratumv1(payload: &[u8]) -> Option<ProtocolDissection> {
    let lf = payload.iter().position(|&b| b == b'\n')?;
    let line = core::str::from_utf8(payload.get(..lf)?)
        .ok()?
        .trim_end_matches('\r');
    let body = line.strip_prefix("{\"id\":")?.strip_suffix('}')?;
    let (id_s, rest) = body.split_once(',')?;
    let rpcid: u64 = id_s.parse().ok()?;
    let mut tokens = String::from("stratumv1");
    push_if(&mut tokens, "rpcid", rpcid, 1);

    if let Some(after_res) = rest.strip_prefix("\"result\":") {
        let res = after_res.strip_suffix(",\"error\":null")?;
        push_str_if(&mut tokens, "result", res, "");
    } else {
        let after_meth = rest.strip_prefix("\"method\":\"")?;
        let (method, after_q) = after_meth.split_once("\",\"params\":")?;
        push_str_if(&mut tokens, "method", method, "mining.subscribe");
        if method == "mining.subscribe"
            && let Some(ua) = after_q
                .strip_prefix("[\"")
                .and_then(|s| s.strip_suffix("\"]"))
            && !ua.contains("\",\"")
        {
            push_str_if(&mut tokens, "useragent", ua, "miner/1.0");
        } else if method == "mining.authorize"
            && let Some(inner) = after_q
                .strip_prefix("[\"")
                .and_then(|s| s.strip_suffix("\",\"x\"]"))
            && !inner.contains('"')
        {
            push_str_if(&mut tokens, "worker", inner, "");
        } else if method == "mining.submit"
            && let Some(inner) = after_q
                .strip_prefix("[\"")
                .and_then(|s| s.strip_suffix("\"]"))
            && let Some((w, j)) = inner.split_once("\",\"")
            && !w.contains('"')
            && !j.contains('"')
        {
            push_str_if(&mut tokens, "worker", w, "");
            push_str_if(&mut tokens, "jobid", j, "");
        } else {
            push_str_if(&mut tokens, "params", after_q, "");
        }
    }

    Some(ProtocolDissection {
        protocol: Protocol::Stratumv1,
        tokens,
        residual_payload: payload.get(lf.checked_add(1)?..)?.to_vec(),
        explicit_transport: None,
    })
}
