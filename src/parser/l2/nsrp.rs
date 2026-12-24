//! Juniper NetScreen Redundancy Protocol (0x8133) (`nsrp`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `nsrp` and all 7 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `nsrp`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "version",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "msgtype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "clusterid",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "vsdgrp",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "memberid",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "encflags",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "nsrplen",
        kind: FieldKind::U16,
    },
];

/// Parses a `nsrp` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_nsrp_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Nsrp, "nsrp", FIELDS, input)
}
