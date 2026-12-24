//! ETSI GeoNetworking (ITS-G5 / V2X) (`gnw`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `gnw` and all 15 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `gnw`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "version",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "basicnh",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "lifetime",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "rhl",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "commonnh",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "htype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "hstype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "tcval",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "flags",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "mhl",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "gnaddr",
        kind: FieldKind::Mac,
    },
    FieldSpec {
        name: "lat",
        kind: FieldKind::I32,
    },
    FieldSpec {
        name: "lon",
        kind: FieldKind::I32,
    },
    FieldSpec {
        name: "speed",
        kind: FieldKind::I16,
    },
    FieldSpec {
        name: "heading",
        kind: FieldKind::U16,
    },
];

/// Parses a `gnw` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_gnw_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Gnw, "gnw", FIELDS, input)
}
