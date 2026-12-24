//! GigE Vision Streaming Protocol (`gvsp`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `gvsp` and all 11 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `gvsp`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "status",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "blockid",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "format",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "packetid",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "payloadtype",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "timestamp",
        kind: FieldKind::U64,
    },
    FieldSpec {
        name: "pixelformat",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "sizex",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "sizey",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "offsetx",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "offsety",
        kind: FieldKind::U32,
    },
];

/// Parses a `gvsp` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_gvsp_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Gvsp, "gvsp", FIELDS, input)
}
