//! Exterior Gateway Protocol (EGP) (`egp`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `egp` and all 8 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `egp`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "version",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "mtype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "code",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "status",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "checksum",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "asnum",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "seqnum",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "egpdata",
        kind: FieldKind::Hex,
    },
];

/// Parses a `egp` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_egp_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Egp, "egp", FIELDS, input)
}
