//! IEEE 802.11F Inter-Access-Point Protocol (`iapp`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `iapp` and all 10 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `iapp`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "version",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "cmd",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "announcereq",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "announceresp",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "handoverreq",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "handoverresp",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "pduid",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "stamac",
        kind: FieldKind::Mac,
    },
    FieldSpec {
        name: "bssid",
        kind: FieldKind::Mac,
    },
    FieldSpec {
        name: "pdus",
        kind: FieldKind::Hex,
    },
];

/// Parses a `iapp` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_iapp_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Iapp, "iapp", FIELDS, input)
}
