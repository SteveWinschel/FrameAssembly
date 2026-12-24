//! GPRS Tunneling Protocol Prime (`gtpprime`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `gtpprime` and all 15 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `gtpprime`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "echorequest",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "echoreply",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "versionnotsup",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "nodealive",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "nodealiveresp",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "redirectreq",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "redirectresp",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "datarecordreq",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "datarecordresp",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "version",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "flags",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "msgtype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "seqnum",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "nodeaddr",
        kind: FieldKind::Ip,
    },
    FieldSpec {
        name: "cause",
        kind: FieldKind::U8,
    },
];

/// Parses a `gtpprime` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_gtpprime_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Gtpprime, "gtpprime", FIELDS, input)
}
