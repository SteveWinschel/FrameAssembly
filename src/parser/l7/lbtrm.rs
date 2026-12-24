//! 29West LBT Reliable Multicast (`lbtrm`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `lbtrm` and all 9 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `lbtrm`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "version",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "msgtype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "nexthdr",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "ucastport",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "sessionid",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "sqn",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "trailsqn",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "leadsqn",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "fectype",
        kind: FieldKind::U8,
    },
];

/// Parses a `lbtrm` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_lbtrm_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Lbtrm, "lbtrm", FIELDS, input)
}
