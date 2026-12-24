//! Trapeze Access Point Access Protocol (TAPA) (`tapa`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `tapa` and all 10 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `tapa`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "tapaver",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "tapafive",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "tapatype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "zeroes",
        kind: FieldKind::Hex,
    },
    FieldSpec {
        name: "tdstmac",
        kind: FieldKind::Mac,
    },
    FieldSpec {
        name: "tsrcmac",
        kind: FieldKind::Mac,
    },
    FieldSpec {
        name: "tapaseq",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "tapalen",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "bodyhex",
        kind: FieldKind::Hex,
    },
    FieldSpec {
        name: "discover",
        kind: FieldKind::Bool,
    },
];

/// Parses a `tapa` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_tapa_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Tapa, "tapa", FIELDS, input)
}
