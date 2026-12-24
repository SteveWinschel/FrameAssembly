//! Extreme/Enterasys WASSP (`wassp`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `wassp` and all 5 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `wassp`.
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
        name: "seqnum",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "length",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "data",
        kind: FieldKind::Hex,
    },
];

/// Parses a `wassp` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_wassp_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Wassp, "wassp", FIELDS, input)
}
