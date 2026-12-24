//! Erlang Distribution Protocol (`erldp`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `erldp` and all 5 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `erldp`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "length",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "tag",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "version",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "flags",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "nodename",
        kind: FieldKind::Str,
    },
];

/// Parses a `erldp` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_erldp_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Erldp, "erldp", FIELDS, input)
}
