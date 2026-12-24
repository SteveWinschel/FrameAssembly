//! DTN Bundle Protocol v6 (`bpv6`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `bpv6` and all 13 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `bpv6`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "procflags",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "fragment",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "admin",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "dontfrag",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "custody",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "singleton",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "priority",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "timestamp",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "seqno",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "lifetime",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "dict",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "data",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "hexdata",
        kind: FieldKind::Hex,
    },
];

/// Parses a `bpv6` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_bpv6_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Bpv6, "bpv6", FIELDS, input)
}
