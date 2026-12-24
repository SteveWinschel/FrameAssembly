//! ZigBee Green Power (ZGP) (`zbeegp`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `zbeegp` and all 4 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `zbeegp`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "gpfcf",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "srcid",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "gpcmd",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "gpdata",
        kind: FieldKind::Hex,
    },
];

/// Parses a `zbeegp` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_zbeegp_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Zbeegp, "zbeegp", FIELDS, input)
}
