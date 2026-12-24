//! Cboe Binary Order Entry (BOE v2) (`cboeboe`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `cboeboe` and all 6 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `cboeboe`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "startmarker",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "msglen",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "msgtype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "matchingunit",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "seqno",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "body",
        kind: FieldKind::Hex,
    },
];

/// Parses a `cboeboe` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_cboeboe_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Cboeboe, "cboeboe", FIELDS, input)
}
