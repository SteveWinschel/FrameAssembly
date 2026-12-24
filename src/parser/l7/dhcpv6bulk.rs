//! DHCPv6 Bulk Leasequery Protocol (`dhcpv6bulk`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `dhcpv6bulk` and all 5 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `dhcpv6bulk`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "size",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "msgtype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "reserved",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "xid",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "options",
        kind: FieldKind::Hex,
    },
];

/// Parses a `dhcpv6bulk` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_dhcpv6bulk_field<'i, 'a>(
    input: &mut Stream<'i, 'a>,
) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Dhcpv6bulk, "dhcpv6bulk", FIELDS, input)
}
