//! IEEE 802.3ad Link Aggregation Marker Protocol (`lacpmarker`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `lacpmarker` and all 10 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `lacpmarker`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "version",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "tlvtype",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "reqport",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "reqsys",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "reqtxid",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "pad",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "termtype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "termlen",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "reservedlen",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "subtype",
        kind: FieldKind::U8,
    },
];

/// Parses a `lacpmarker` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_lacpmarker_field<'i, 'a>(
    input: &mut Stream<'i, 'a>,
) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Lacpmarker, "lacpmarker", FIELDS, input)
}
