//! IBM WebSphere MQ (`mq`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `mq` and all 10 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `mq`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "structid",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "byteorder",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "segtype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "cflags1",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "cflags2",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "luwid",
        kind: FieldKind::Hex,
    },
    FieldSpec {
        name: "encoding",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "ccsid",
        kind: FieldKind::I16,
    },
    FieldSpec {
        name: "convid",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "reqid",
        kind: FieldKind::U32,
    },
];

/// Parses a `mq` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_mq_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Mq, "mq", FIELDS, input)
}
