//! UDP-based Data Transfer (UDT v4) (`udt`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `udt` and all 8 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `udt`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "iscontrol",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "type",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "seqno",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "addinfo",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "msgno",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "timestamp",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "dstsockid",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "data",
        kind: FieldKind::Hex,
    },
];

/// Parses a `udt` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_udt_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Udt, "udt", FIELDS, input)
}
