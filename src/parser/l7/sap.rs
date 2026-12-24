//! Session Announcement Protocol (SAP/SDP) (`sap`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `sap` and all 13 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `sap`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "version",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "ipv6addr",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "deletion",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "encrypted",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "compressed",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "msgidhash",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "originip",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "mimetype",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "sessionname",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "mediaport",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "groupip",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "rtpmap",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "sdp",
        kind: FieldKind::Str,
    },
];

/// Parses a `sap` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_sap_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Sap, "sap", FIELDS, input)
}
