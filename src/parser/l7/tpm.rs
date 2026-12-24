//! TPM 2.0 Command/Response Protocol (`tpm`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `tpm` and all 10 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `tpm`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "tag",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "paramsize",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "cmdcode",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "startup",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "bytesreq",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "cap",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "prop",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "propcount",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "response",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "bodyhex",
        kind: FieldKind::Hex,
    },
];

/// Parses a `tpm` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_tpm_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Tpm, "tpm", FIELDS, input)
}
