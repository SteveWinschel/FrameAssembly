//! Versatile Message Transaction Protocol (VMTP) (`vmtp`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `vmtp` and all 5 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `vmtp`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "clientid",
        kind: FieldKind::U64,
    },
    FieldSpec {
        name: "transid",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "dlvrmask",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "control",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "code",
        kind: FieldKind::U32,
    },
];

/// Parses a `vmtp` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_vmtp_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Vmtp, "vmtp", FIELDS, input)
}
