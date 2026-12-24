//! Alcatel-Lucent Universal Alcatel over UDP (`uaudp`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `uaudp` and all 8 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `uaudp`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "opcode",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "version",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "winsize",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "mtu",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "qostos",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "qosvlid",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "qospri",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "data",
        kind: FieldKind::Hex,
    },
];

/// Parses a `uaudp` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_uaudp_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Uaudp, "uaudp", FIELDS, input)
}
