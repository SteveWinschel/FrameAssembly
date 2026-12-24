//! MS-DNSP DNS Server Management RPC (`dnsserverrpc`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `dnsserverrpc` and all 10 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `dnsserverrpc`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "ifuuid",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "ifver",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "opnum",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "ptype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "flags1",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "flags2",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "actid",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "objid",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "seqnum",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "stubhex",
        kind: FieldKind::Hex,
    },
];

/// Parses a `dnsserverrpc` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_dnsserverrpc_field<'i, 'a>(
    input: &mut Stream<'i, 'a>,
) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Dnsserverrpc, "dnsserverrpc", FIELDS, input)
}
