//! Ethernet Configuration Testing Protocol (LOOP/ECTP) (`ectp`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `ectp` and all 10 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `ectp`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "skipcount",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "function",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "fwdaddr",
        kind: FieldKind::Mac,
    },
    FieldSpec {
        name: "func2",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "receipt",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "reply",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "forward",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "fwdaddr2",
        kind: FieldKind::Mac,
    },
    FieldSpec {
        name: "pattern",
        kind: FieldKind::Hex,
    },
    FieldSpec {
        name: "patlen",
        kind: FieldKind::U16,
    },
];

/// Parses a `ectp` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_ectp_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Ectp, "ectp", FIELDS, input)
}
