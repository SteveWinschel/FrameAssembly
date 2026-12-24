//! BitTorrent UDP Tracker Protocol (`bttracker`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `bttracker` and all 14 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `bttracker`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "protoid",
        kind: FieldKind::U64,
    },
    FieldSpec {
        name: "action",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "txid",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "connid",
        kind: FieldKind::U64,
    },
    FieldSpec {
        name: "infohash",
        kind: FieldKind::Hex,
    },
    FieldSpec {
        name: "peerid",
        kind: FieldKind::Hex,
    },
    FieldSpec {
        name: "downloaded",
        kind: FieldKind::U64,
    },
    FieldSpec {
        name: "left",
        kind: FieldKind::U64,
    },
    FieldSpec {
        name: "uploaded",
        kind: FieldKind::U64,
    },
    FieldSpec {
        name: "event",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "peerip",
        kind: FieldKind::Ip,
    },
    FieldSpec {
        name: "peerkey",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "numwant",
        kind: FieldKind::I32,
    },
    FieldSpec {
        name: "peerport",
        kind: FieldKind::U16,
    },
];

/// Parses a `bttracker` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_bttracker_field<'i, 'a>(
    input: &mut Stream<'i, 'a>,
) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Bttracker, "bttracker", FIELDS, input)
}
