//! Kermit File Transfer Protocol (`kermit`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `kermit` and all 10 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `kermit`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "mark",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "pktlen",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "seqno",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "pkttype",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "maxl",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "timeo",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "npad",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "eol",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "data",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "check",
        kind: FieldKind::Str,
    },
];

/// Parses a `kermit` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_kermit_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Kermit, "kermit", FIELDS, input)
}
