//! Intel Omni-Path Fabric Executive Header (`opafe`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `opafe` and all 12 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `opafe`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "hdrver",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "msglen",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "oobmagic",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "basever",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "mgmtclass",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "classver",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "method",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "status",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "attrid",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "attrmod",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "tid",
        kind: FieldKind::U64,
    },
    FieldSpec {
        name: "madhex",
        kind: FieldKind::Hex,
    },
];

/// Parses a `opafe` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_opafe_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Opafe, "opafe", FIELDS, input)
}
