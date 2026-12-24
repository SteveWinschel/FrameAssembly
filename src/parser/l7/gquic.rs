//! Google QUIC (gQUIC) (`gquic`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `gquic` and all 7 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `gquic`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "puflags",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "cid",
        kind: FieldKind::U64,
    },
    FieldSpec {
        name: "version",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "pktnum",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "reset",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "nonce",
        kind: FieldKind::Hex,
    },
    FieldSpec {
        name: "authhash",
        kind: FieldKind::Hex,
    },
];

/// Parses a `gquic` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_gquic_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Gquic, "gquic", FIELDS, input)
}
