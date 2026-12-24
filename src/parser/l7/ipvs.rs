//! Linux IPVS Sync Daemon (`ipvs`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `ipvs` and all 11 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `ipvs`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "syncid",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "version",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "nrconns",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "v4entry",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "clientip",
        kind: FieldKind::Ip,
    },
    FieldSpec {
        name: "vip",
        kind: FieldKind::Ip,
    },
    FieldSpec {
        name: "rip",
        kind: FieldKind::Ip,
    },
    FieldSpec {
        name: "vport",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "rport",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "proto",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "state",
        kind: FieldKind::U16,
    },
];

/// Parses a `ipvs` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_ipvs_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Ipvs, "ipvs", FIELDS, input)
}
