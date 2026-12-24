//! IEEE 1722.1 AVDECC Control (AECP) (`avdeccaecp`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `avdeccaecp` and all 6 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `avdeccaecp`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "msgtype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "status",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "targetid",
        kind: FieldKind::U64,
    },
    FieldSpec {
        name: "ctrlid",
        kind: FieldKind::U64,
    },
    FieldSpec {
        name: "seqid",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "cmdtype",
        kind: FieldKind::U16,
    },
];

/// Parses a `avdeccaecp` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_avdeccaecp_field<'i, 'a>(
    input: &mut Stream<'i, 'a>,
) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Avdeccaecp, "avdeccaecp", FIELDS, input)
}
