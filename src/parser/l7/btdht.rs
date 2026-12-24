//! BitTorrent Mainline DHT Protocol (`btdht`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `btdht` and all 11 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `btdht`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "msgtype",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "query",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "txid",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "nodeid",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "target",
        kind: FieldKind::Hex,
    },
    FieldSpec {
        name: "infohash",
        kind: FieldKind::Hex,
    },
    FieldSpec {
        name: "token",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "port",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "impliedport",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "errcode",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "errmsg",
        kind: FieldKind::Str,
    },
];

/// Parses a `btdht` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_btdht_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Btdht, "btdht", FIELDS, input)
}
