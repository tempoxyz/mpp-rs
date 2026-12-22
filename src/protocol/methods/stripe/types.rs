//! Stripe-specific types for MPP.

use serde::{Deserialize, Serialize};

/// Stripe-specific method details nested under `methodDetails` in the challenge request.
///
/// Matches the mppx wire format where `networkId`, `paymentMethodTypes`, and `metadata`
/// are nested inside the `methodDetails` field of the `ChargeRequest`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct StripeMethodDetails {
    /// Stripe Business Network profile ID.
    #[serde(rename = "networkId")]
    pub network_id: String,

    /// Accepted Stripe payment method types (e.g., ["card"]).
    #[serde(rename = "paymentMethodTypes")]
    pub payment_method_types: Vec<String>,

    /// Optional metadata key-value pairs.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub metadata: Option<std::collections::HashMap<String, String>>,

    /// Whether the seller's Stripe account is in live (`true`) or test
    /// (`false`) mode. Absent when the server does not say.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub livemode: Option<bool>,
}

/// Client credential payload for Stripe charge.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StripeCredentialPayload {
    /// Shared Payment Token from Stripe.
    pub spt: String,

    /// Optional external reference ID.
    #[serde(rename = "externalId", skip_serializing_if = "Option::is_none")]
    pub external_id: Option<String>,
}

/// Server-side Stripe Connect settlement parameters applied to the
/// PaymentIntent a Stripe charge creates.
///
/// These are settlement policy the server controls, never part of the MPP
/// Challenge, and they are validated before the PaymentIntent is created.
/// Field names match mppx's `ConnectSettlement`, so a settlement can be
/// loaded from the same JSON configuration.
///
/// See <https://paymentauth.org/draft-stripe-charge-00.html#name-stripe-connect-settlement>
/// and <https://docs.stripe.com/connect/destination-charges>.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConnectSettlement {
    /// Connected account used as the Stripe account context for the request,
    /// sent as the `Stripe-Account` header.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stripe_account: Option<String>,

    /// Platform application fee amount in the smallest currency unit
    /// (`application_fee_amount`). At most the PaymentIntent amount.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub application_fee_amount: Option<u64>,

    /// Connected account used as the business of record (`on_behalf_of`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub on_behalf_of: Option<String>,

    /// Destination transfer created from the PaymentIntent (`transfer_data`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transfer_data: Option<TransferData>,

    /// Reconciliation token linking related charges and transfers
    /// (`transfer_group`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transfer_group: Option<String>,
}

/// Destination transfer of a [`ConnectSettlement`] (`transfer_data`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TransferData {
    /// Connected account that receives the transferred funds
    /// (`transfer_data[destination]`).
    pub destination: String,

    /// Amount transferred to `destination` in the smallest currency unit
    /// (`transfer_data[amount]`). At most the PaymentIntent amount; Stripe
    /// transfers the whole amount less fees when unset.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub amount: Option<u64>,
}

/// Result returned by the `create_token` callback.
#[derive(Debug, Clone)]
pub struct CreateTokenResult {
    /// Shared Payment Token from Stripe.
    pub spt: String,
    /// Optional per-payment external reference ID.
    ///
    /// Only used as a fallback: an `externalId` bound into the challenge
    /// request is echoed in the credential instead.
    pub external_id: Option<String>,
}

impl From<String> for CreateTokenResult {
    fn from(spt: String) -> Self {
        Self {
            spt,
            external_id: None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_stripe_credential_payload_serde() {
        let payload = StripeCredentialPayload {
            spt: "spt_test_abc123".to_string(),
            external_id: Some("order-42".to_string()),
        };
        let json = serde_json::to_string(&payload).unwrap();
        assert!(json.contains("\"spt\":\"spt_test_abc123\""));
        assert!(json.contains("\"externalId\":\"order-42\""));
        let parsed: StripeCredentialPayload = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed.spt, "spt_test_abc123");
        assert_eq!(parsed.external_id.as_deref(), Some("order-42"));
    }

    #[test]
    fn test_stripe_credential_payload_without_external_id() {
        let payload = StripeCredentialPayload {
            spt: "spt_test_xyz".to_string(),
            external_id: None,
        };
        let json = serde_json::to_string(&payload).unwrap();
        assert!(!json.contains("externalId"));
    }

    #[test]
    fn test_stripe_method_details_serde() {
        let details = StripeMethodDetails {
            network_id: "internal".to_string(),
            payment_method_types: vec!["card".to_string()],
            metadata: None,
            livemode: None,
        };
        let json = serde_json::to_string(&details).unwrap();
        assert!(json.contains("\"networkId\":\"internal\""));
        assert!(json.contains("\"paymentMethodTypes\":[\"card\"]"));
        let parsed: StripeMethodDetails = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed.network_id, "internal");
    }

    #[test]
    fn test_stripe_method_details_with_metadata() {
        let mut metadata = std::collections::HashMap::new();
        metadata.insert("order_id".to_string(), "12345".to_string());
        let details = StripeMethodDetails {
            network_id: "internal".to_string(),
            payment_method_types: vec!["card".to_string()],
            metadata: Some(metadata),
            livemode: None,
        };
        let json = serde_json::to_string(&details).unwrap();
        assert!(json.contains("\"order_id\":\"12345\""));
    }

    #[test]
    fn test_create_token_result_from_string() {
        let result: CreateTokenResult = "spt_123".to_string().into();
        assert_eq!(result.spt, "spt_123");
        assert!(result.external_id.is_none());
    }
}
