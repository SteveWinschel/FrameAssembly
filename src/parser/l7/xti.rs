//! Deutsche Börse Enhanced Cash Trading Interface 10.0 (XTI) (`xti`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `xti` and all 12 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `xti`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "templateid",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "bodylen",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "msgseqnum",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "networkmsgid",
        kind: FieldKind::Hex,
    },
    FieldSpec {
        name: "sessionid",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "applsubid",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "partitionid",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "applid",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "heartbtint",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "sendercompid",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "clordid",
        kind: FieldKind::U64,
    },
    FieldSpec {
        name: "securityid",
        kind: FieldKind::I64,
    },
];

/// Parses a `xti` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_xti_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Xti, "xti", FIELDS, input)
}
