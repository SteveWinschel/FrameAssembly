//! IEEE 802.2 SNAP Frame (RFC 1042) (`snap`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `snap` and all 3 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `snap`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "oui",
        kind: FieldKind::Hex,
    },
    FieldSpec {
        name: "pid",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "snapdata",
        kind: FieldKind::Hex,
    },
];

/// Parses a `snap` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_snap_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Snap, "snap", FIELDS, input)
}
