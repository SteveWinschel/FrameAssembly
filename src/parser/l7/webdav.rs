//! WebDAV HTTP Extensions (`webdav`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `webdav` and all 9 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `webdav`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "method",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "uri",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "hosthdr",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "depth",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "destination",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "overwrite",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "locktoken",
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

/// Parses a `webdav` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_webdav_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Webdav, "webdav", FIELDS, input)
}
