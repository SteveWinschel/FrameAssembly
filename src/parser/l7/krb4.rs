//! Kerberos Version 4 (`krb4`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `krb4` and all 12 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `krb4`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "kdcreq",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "kdcreply",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "apreq",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "version",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "littleendian",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "msgtype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "name",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "instance",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "realm",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "sname",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "sinstance",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "lifetime",
        kind: FieldKind::U8,
    },
];

/// Parses a `krb4` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_krb4_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Krb4, "krb4", FIELDS, input)
}
