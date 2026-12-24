//! Realm Specific IP Protocol (`realmrsip`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `realmrsip` and all 10 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `realmrsip`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "version",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "msgtype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "regreq",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "regresp",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "deregreq",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "assignreq",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "freereq",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "extendreq",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "clientid",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "params",
        kind: FieldKind::Hex,
    },
];

/// Parses a `realmrsip` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_realmrsip_field<'i, 'a>(
    input: &mut Stream<'i, 'a>,
) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Realmrsip, "realmrsip", FIELDS, input)
}
