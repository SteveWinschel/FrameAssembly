//! AudioCodes Debug Recording Trace (`acdr`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `acdr` and all 10 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `acdr`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "version",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "timestamp",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "srcid",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "dstid",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "extradata",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "tracepoint",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "mediatype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "ploffset",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "channel",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "tracebody",
        kind: FieldKind::Hex,
    },
];

/// Parses a `acdr` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_acdr_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Acdr, "acdr", FIELDS, input)
}
