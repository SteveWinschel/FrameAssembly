//! Point-to-Point Tunneling Protocol (PPTP) (`pptp`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `pptp` and all 11 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `pptp`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "msgtype",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "ctrltype",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "cookie",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "version",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "framing",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "bearer",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "maxchannels",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "firmware",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "hostname",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "vendor",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "callid",
        kind: FieldKind::U16,
    },
];

/// Parses a `pptp` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_pptp_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Pptp, "pptp", FIELDS, input)
}
