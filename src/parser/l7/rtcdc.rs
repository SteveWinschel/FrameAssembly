//! WebRTC DataChannel Establishment Protocol (`rtcdc`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `rtcdc` and all 10 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `rtcdc`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "openreq",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "openack",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "msgtype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "chantype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "priority",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "reliability",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "label",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "subproto",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "ordered",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "unordered",
        kind: FieldKind::Flag,
    },
];

/// Parses a `rtcdc` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_rtcdc_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Rtcdc, "rtcdc", FIELDS, input)
}
