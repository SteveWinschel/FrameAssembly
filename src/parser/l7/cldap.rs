//! Connectionless LDAP (CLDAP) (`cldap`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `cldap` and all 12 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `cldap`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "msgid",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "searchreq",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "searchres",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "searchdone",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "basedn",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "scope",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "deref",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "sizelimit",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "timelimit",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "typesonly",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "filter",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "resultcode",
        kind: FieldKind::U8,
    },
];

/// Parses a `cldap` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_cldap_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Cldap, "cldap", FIELDS, input)
}
