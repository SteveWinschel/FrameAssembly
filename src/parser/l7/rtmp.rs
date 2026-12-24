//! Real-Time Messaging Protocol (RTMP) (`rtmp`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `rtmp` and all 10 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `rtmp`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "fmt",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "csid",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "timestamp",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "msgtype",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "streamid",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "chunksize",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "winacksize",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "limittype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "seqno",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "data",
        kind: FieldKind::Hex,
    },
];

/// Parses a `rtmp` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_rtmp_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Rtmp, "rtmp", FIELDS, input)
}
