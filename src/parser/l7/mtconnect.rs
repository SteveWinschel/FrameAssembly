//! MTConnect Manufacturing Telemetry (`mtconnect`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `mtconnect` and all 10 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `mtconnect`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "method",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "endpoint",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "path",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "fromseq",
        kind: FieldKind::U64,
    },
    FieldSpec {
        name: "count",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "hosthdr",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "instanceid",
        kind: FieldKind::U64,
    },
    FieldSpec {
        name: "sender",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "status",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "body",
        kind: FieldKind::Str,
    },
];

/// Parses a `mtconnect` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_mtconnect_field<'i, 'a>(
    input: &mut Stream<'i, 'a>,
) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Mtconnect, "mtconnect", FIELDS, input)
}
