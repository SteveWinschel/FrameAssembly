//! Lightweight Access Point Protocol (`lwapp`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `lwapp` and all 11 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `lwapp`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "control",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "dataplane",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "apid",
        kind: FieldKind::Mac,
    },
    FieldSpec {
        name: "version",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "rid",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "fragbit",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "lastfrag",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "fragid",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "msgtype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "seqnum",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "elems",
        kind: FieldKind::Hex,
    },
];

/// Parses a `lwapp` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_lwapp_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Lwapp, "lwapp", FIELDS, input)
}
