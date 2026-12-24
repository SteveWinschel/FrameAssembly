//! EtherIP (Ethernet-within-IP Encapsulation) (`etherip`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `etherip` and all 12 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `etherip`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "version",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "reserved",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "innerdstmac",
        kind: FieldKind::Mac,
    },
    FieldSpec {
        name: "innersrcmac",
        kind: FieldKind::Mac,
    },
    FieldSpec {
        name: "innerethertype",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "cvlan",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "innerpcp",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "innersrcip",
        kind: FieldKind::Ip,
    },
    FieldSpec {
        name: "innerdstip",
        kind: FieldKind::Ip,
    },
    FieldSpec {
        name: "innerproto",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "innersport",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "innerdport",
        kind: FieldKind::U16,
    },
];

/// Parses a `etherip` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_etherip_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Etherip, "etherip", FIELDS, input)
}
