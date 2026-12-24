//! Message Send Protocol 2 (MSP) (`msp`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `msp` and all 7 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `msp`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "rev",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "recipient",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "reciptty",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "sender",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "sendtty",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "cookie",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "message",
        kind: FieldKind::Str,
    },
];

/// Parses a `msp` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_msp_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Msp, "msp", FIELDS, input)
}
