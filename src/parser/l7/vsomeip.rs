//! COVESA vSomeIP Internal Routing IPC (`vsomeip`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `vsomeip` and all 7 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `vsomeip`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "magicstart",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "command",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "version",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "client",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "size",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "magicend",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "data",
        kind: FieldKind::Hex,
    },
];

/// Parses a `vsomeip` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_vsomeip_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Vsomeip, "vsomeip", FIELDS, input)
}
