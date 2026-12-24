//! Neighborhood Watch Protocol (`nwp`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `nwp` and all 6 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `nwp`.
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
        name: "hidcount",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "haddrlen",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "hid",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "haddr",
        kind: FieldKind::Hex,
    },
];

/// Parses a `nwp` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_nwp_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Nwp, "nwp", FIELDS, input)
}
