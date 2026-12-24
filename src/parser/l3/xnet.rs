//! Cross Net Debugger (XNET) (`xnet`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `xnet` and all 4 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `xnet`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "opcode",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "flags",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "sessionid",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "seqnum",
        kind: FieldKind::U16,
    },
];

/// Parses a `xnet` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_xnet_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Xnet, "xnet", FIELDS, input)
}
