//! ATM over TCP (ATMTCP) (`atmtcp`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `atmtcp` and all 10 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `atmtcp`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "vpi",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "vci",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "length",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "control",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "cmdtype",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "result",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "qosclass",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "pcr",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "body",
        kind: FieldKind::Hex,
    },
    FieldSpec {
        name: "padlen",
        kind: FieldKind::U16,
    },
];

/// Parses a `atmtcp` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_atmtcp_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Atmtcp, "atmtcp", FIELDS, input)
}
