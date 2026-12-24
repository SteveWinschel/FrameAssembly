//! CiA 309-3 CANopen ASCII Gateway (`cia3093`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `cia3093` and all 9 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `cia3093`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "seqno",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "netnum",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "nodeid",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "command",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "index",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "subindex",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "datatype",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "value",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "response",
        kind: FieldKind::Str,
    },
];

/// Parses a `cia3093` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_cia3093_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Cia3093, "cia3093", FIELDS, input)
}
