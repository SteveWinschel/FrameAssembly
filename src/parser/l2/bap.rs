//! PPP Bandwidth Allocation Protocol (`bap`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `bap` and all 6 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `bap`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "sessionid",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "code",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "ident",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "linkspeed",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "linktype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "optdata",
        kind: FieldKind::Hex,
    },
];

/// Parses a `bap` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_bap_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Bap, "bap", FIELDS, input)
}
