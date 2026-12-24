//! O-RAN E2 Application Protocol (`e2ap`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `e2ap` and all 16 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `e2ap`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "initiating",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "success",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "unsuccess",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "proccode",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "criticality",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "reset",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "errorind",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "setup",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "setupresp",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "iebytes",
        kind: FieldKind::Hex,
    },
    FieldSpec {
        name: "e2setup",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "ricsub",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "ricind",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "ricctrl",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "ricreqid",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "ranfuncid",
        kind: FieldKind::U16,
    },
];

/// Parses a `e2ap` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_e2ap_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::E2ap, "e2ap", FIELDS, input)
}
