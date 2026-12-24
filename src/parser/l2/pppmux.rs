//! PPP Multiplexing (`pppmux`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `pppmux` and all 5 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `pppmux`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "sessionid",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "pff",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "lxt",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "subpid",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "subdata",
        kind: FieldKind::Hex,
    },
];

/// Parses a `pppmux` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_pppmux_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Pppmux, "pppmux", FIELDS, input)
}
