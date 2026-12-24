//! WiMAX ASN Control Plane (`wimaxasncp`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `wimaxasncp` and all 10 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `wimaxasncp`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "version",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "flags",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "functype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "opid",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "msgtype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "msid",
        kind: FieldKind::Mac,
    },
    FieldSpec {
        name: "tid",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "tlvs",
        kind: FieldKind::Hex,
    },
    FieldSpec {
        name: "req",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "resp",
        kind: FieldKind::Flag,
    },
];

/// Parses a `wimaxasncp` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_wimaxasncp_field<'i, 'a>(
    input: &mut Stream<'i, 'a>,
) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Wimaxasncp, "wimaxasncp", FIELDS, input)
}
