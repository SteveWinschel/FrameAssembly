//! IBM Remote Program Load (RPL) (`ibmrpl`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `ibmrpl` and all 10 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `ibmrpl`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "length",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "cmd",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "find",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "found",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "sendfile",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "filedata",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "correlator",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "respcorrelator",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "maxframe",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "connclass",
        kind: FieldKind::U16,
    },
];

/// Parses a `ibmrpl` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_ibmrpl_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Ibmrpl, "ibmrpl", FIELDS, input)
}
