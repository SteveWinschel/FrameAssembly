//! D-STAR DSVT Voice/Data Stream (`dstar`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `dstar` and all 9 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `dstar`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "magic",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "config",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "streamid",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "pktid",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "rptr2",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "rptr1",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "yourcall",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "mycall",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "suffix",
        kind: FieldKind::Str,
    },
];

/// Parses a `dstar` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_dstar_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Dstar, "dstar", FIELDS, input)
}
