//! Sippy RTPproxy Control Protocol (`rtpproxy`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `rtpproxy` and all 14 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `rtpproxy`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "versioncmd",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "update",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "lookup",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "delete",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "info",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "record",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "query",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "cookie",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "cmd",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "callid",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "mediaip",
        kind: FieldKind::Ip,
    },
    FieldSpec {
        name: "mediaport",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "fromtag",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "totag",
        kind: FieldKind::Str,
    },
];

/// Parses a `rtpproxy` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_rtpproxy_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Rtpproxy, "rtpproxy", FIELDS, input)
}
