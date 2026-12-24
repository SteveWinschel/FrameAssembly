//! IEC 61850-90-5 Routable Sampled Values (R-SV) (`rsv`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `rsv` and all 13 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `rsv`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "li",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "ti",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "si",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "spduseq",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "vernum",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "timeofkey",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "timetonext",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "secflags",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "keyid",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "svid",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "smpcnt",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "confrev",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "smpsynch",
        kind: FieldKind::U8,
    },
];

/// Parses a `rsv` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_rsv_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Rsv, "rsv", FIELDS, input)
}
