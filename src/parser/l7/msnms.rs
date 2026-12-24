//! MSN Messenger Service (MSNP) (`msnms`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `msnms` and all 10 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `msnms`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "cmd",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "trid",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "args",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "dialect",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "locale",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "os",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "email",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "authmode",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "body",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "raw",
        kind: FieldKind::Str,
    },
];

/// Parses a `msnms` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_msnms_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Msnms, "msnms", FIELDS, input)
}
