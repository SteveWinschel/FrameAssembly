//! Linux Netdump Protocol (`netdump`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `netdump` and all 7 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `netdump`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "magic",
        kind: FieldKind::U64,
    },
    FieldSpec {
        name: "seqnr",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "command",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "fromval",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "toval",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "code",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "info",
        kind: FieldKind::U32,
    },
];

/// Parses a `netdump` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_netdump_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Netdump, "netdump", FIELDS, input)
}
