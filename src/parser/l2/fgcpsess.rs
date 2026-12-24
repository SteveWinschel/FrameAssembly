//! Fortinet FGCP Cluster Session Sync (`fgcpsess`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `fgcpsess` and all 3 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `fgcpsess`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "magic",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "sesstype",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "innerip",
        kind: FieldKind::Hex,
    },
];

/// Parses a `fgcpsess` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_fgcpsess_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Fgcpsess, "fgcpsess", FIELDS, input)
}
