//! Microsoft Proxy Protocol (`msproxy`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `msproxy` and all 10 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `msproxy`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "clientid",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "version",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "serverid",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "serverack",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "clientack",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "seqnum",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "command",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "serveraddr",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "serverport",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "bindport",
        kind: FieldKind::U16,
    },
];

/// Parses a `msproxy` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_msproxy_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Msproxy, "msproxy", FIELDS, input)
}
