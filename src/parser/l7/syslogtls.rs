//! Syslog over TLS (`syslogtls`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `syslogtls` and all 7 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `syslogtls`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "sni",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "alpn",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "recordversion",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "handshakeversion",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "ciphersuite",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "pri",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "msg",
        kind: FieldKind::Str,
    },
];

/// Parses a `syslogtls` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_syslogtls_field<'i, 'a>(
    input: &mut Stream<'i, 'a>,
) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Syslogtls, "syslogtls", FIELDS, input)
}
