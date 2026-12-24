//! ZigBee Device Profile (ZDP) (`zbeezdp`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `zbeezdp` and all 6 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `zbeezdp`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "panid",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "clusterid",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "zdpseq",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "nwkaddr",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "profileid",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "zdpdata",
        kind: FieldKind::Hex,
    },
];

/// Parses a `zbeezdp` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_zbeezdp_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Zbeezdp, "zbeezdp", FIELDS, input)
}
