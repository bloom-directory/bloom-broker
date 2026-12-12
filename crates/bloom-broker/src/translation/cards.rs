//! Public card and record projections across the nominal API boundary.
use bloom_broker_api as north;
use bloom_signer_api as south;

pub(crate) fn record(value: south::RecordPublic) -> north::RecordPublic {
    north::RecordPublic {
        record_id: value.record_id,
        kind: kind(value.kind),
        label: value.label,
        origin: value.origin,
        fields: value.fields.into_iter().map(field).collect(),
        revision: value.revision,
    }
}

pub(crate) fn kind(value: south::RecordKind) -> north::RecordKind {
    match value {
        south::RecordKind::Person => north::RecordKind::Person,
        south::RecordKind::Login => north::RecordKind::Login,
        south::RecordKind::Item => north::RecordKind::Item,
    }
}

pub(crate) fn kind_to_signer(value: north::RecordKind) -> south::RecordKind {
    match value {
        north::RecordKind::Person => south::RecordKind::Person,
        north::RecordKind::Login => south::RecordKind::Login,
        north::RecordKind::Item => south::RecordKind::Item,
    }
}

fn field(value: south::RecordField) -> north::RecordField {
    match value {
        south::RecordField::GivenName => north::RecordField::GivenName,
        south::RecordField::FamilyName => north::RecordField::FamilyName,
        south::RecordField::BornOn => north::RecordField::BornOn,
        south::RecordField::Gender => north::RecordField::Gender,
        south::RecordField::Nationality => north::RecordField::Nationality,
        south::RecordField::Email => north::RecordField::Email,
        south::RecordField::Phone => north::RecordField::Phone,
        south::RecordField::DocumentKind => north::RecordField::DocumentKind,
        south::RecordField::DocumentNumber => north::RecordField::DocumentNumber,
        south::RecordField::DocumentCountry => north::RecordField::DocumentCountry,
        south::RecordField::DocumentExpiry => north::RecordField::DocumentExpiry,
        south::RecordField::AddressLine1 => north::RecordField::AddressLine1,
        south::RecordField::AddressLine2 => north::RecordField::AddressLine2,
        south::RecordField::City => north::RecordField::City,
        south::RecordField::Region => north::RecordField::Region,
        south::RecordField::PostalCode => north::RecordField::PostalCode,
        south::RecordField::Country => north::RecordField::Country,
        south::RecordField::Username => north::RecordField::Username,
        south::RecordField::Password => north::RecordField::Password,
        south::RecordField::Value => north::RecordField::Value,
    }
}

pub(crate) fn card(value: south::CardPublic) -> north::CardPublic {
    north::CardPublic {
        card_id: value.card_id,
        label: value.label,
        brand: value.brand,
        last4: value.last4,
    }
}

pub(crate) fn status(value: south::CardOperationStatus) -> north::CardOperationStatus {
    north::CardOperationStatus {
        operation_id: value.operation_id,
        state: match value.state {
            south::CardOperationState::Prepared => north::CardOperationState::Prepared,
            south::CardOperationState::Consumed => north::CardOperationState::Consumed,
            south::CardOperationState::Succeeded => north::CardOperationState::Succeeded,
            south::CardOperationState::Failed => north::CardOperationState::Failed,
            south::CardOperationState::Cancelled => north::CardOperationState::Cancelled,
            south::CardOperationState::Expired => north::CardOperationState::Expired,
            south::CardOperationState::Missing => north::CardOperationState::Missing,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn projections_preserve_every_wire_field() {
        let record = south::RecordPublic {
            record_id: south::Token::new("test").unwrap(),
            kind: south::RecordKind::Login,
            label: "Test".into(),
            origin: Some("https://shop.example".into()),
            fields: vec![
                south::RecordField::GivenName,
                south::RecordField::FamilyName,
                south::RecordField::BornOn,
                south::RecordField::Gender,
                south::RecordField::Nationality,
                south::RecordField::Email,
                south::RecordField::Phone,
                south::RecordField::DocumentKind,
                south::RecordField::DocumentNumber,
                south::RecordField::DocumentCountry,
                south::RecordField::DocumentExpiry,
                south::RecordField::AddressLine1,
                south::RecordField::AddressLine2,
                south::RecordField::City,
                south::RecordField::Region,
                south::RecordField::PostalCode,
                south::RecordField::Country,
                south::RecordField::Username,
                south::RecordField::Password,
            ],
            revision: "rev-1".into(),
        };
        assert_eq!(
            serde_json::to_value(super::record(record.clone())).unwrap(),
            serde_json::to_value(record).unwrap()
        );
        let card = south::CardPublic {
            card_id: south::Token::new("test").unwrap(),
            label: "Test".into(),
            brand: "Visa".into(),
            last4: "4242".into(),
        };
        assert_eq!(
            serde_json::to_value(super::card(card.clone())).unwrap(),
            serde_json::to_value(card).unwrap()
        );
        for state in [
            south::CardOperationState::Prepared,
            south::CardOperationState::Consumed,
            south::CardOperationState::Succeeded,
            south::CardOperationState::Failed,
            south::CardOperationState::Cancelled,
            south::CardOperationState::Expired,
            south::CardOperationState::Missing,
        ] {
            let status = south::CardOperationStatus {
                operation_id: south::OperationId::from_bytes([1; 32]),
                state,
                receipt: None,
                output_aad: None,
            };
            assert_eq!(
                serde_json::to_value(super::status(status.clone())).unwrap(),
                serde_json::to_value(status).unwrap()
            );
        }
    }
}
