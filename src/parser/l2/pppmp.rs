//! PPP Multilink Protocol (`pppmp`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `pppmp` and all 5 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `pppmp`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "sessionid",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "fragflags",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "mpseq",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "innerpid",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "fragdata",
        kind: FieldKind::Hex,
    },
];

/// Parses a `pppmp` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_pppmp_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Pppmp, "pppmp", FIELDS, input)
}
