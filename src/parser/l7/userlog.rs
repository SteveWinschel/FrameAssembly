//! H3C/Huawei UserLog Telemetry (`userlog`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `userlog` and all 8 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `userlog`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "version",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "logtype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "count",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "timestamp",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "proto",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "srcip",
        kind: FieldKind::Ipv4,
    },
    FieldSpec {
        name: "dstip",
        kind: FieldKind::Ipv4,
    },
    FieldSpec {
        name: "data",
        kind: FieldKind::Hex,
    },
];

/// Parses a `userlog` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_userlog_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Userlog, "userlog", FIELDS, input)
}
