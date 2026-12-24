//! Host Monitoring Protocol (HMP) (`hmp`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `hmp` and all 4 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `hmp`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "mtype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "version",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "seqnum",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "hmpdata",
        kind: FieldKind::Hex,
    },
];

/// Parses a `hmp` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_hmp_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Hmp, "hmp", FIELDS, input)
}
