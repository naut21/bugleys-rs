use crate::types::{AccountSettings, AuthenticationCreds};
use crate::utils::crypto::{random_bytes, signed_key_pair, Curve};
use crate::utils::generics::generate_registration_id;
use base64::Engine;

/// Initializes fresh multi-device authentication credentials mirroring `initAuthCreds`.
pub fn init_auth_creds() -> AuthenticationCreds {
    let identity_key = Curve::generate_signing_key_pair();
    let signed_pre_key =
        signed_key_pair(&identity_key, 1).expect("signed pre-key generation should not fail");
    let adv_secret_key = base64::engine::general_purpose::STANDARD.encode(random_bytes(32));

    AuthenticationCreds {
        noise_key: Curve::generate_key_pair(),
        pairing_ephemeral_key_pair: Curve::generate_key_pair(),
        signed_identity_key: identity_key,
        signed_pre_key,
        registration_id: generate_registration_id(),
        adv_secret_key,
        next_pre_key_id: 1,
        first_unuploaded_pre_key_id: 1,
        account_sync_counter: 0,
        processed_history_messages: Vec::new(),
        account_settings: AccountSettings::default(),
        registered: false,
        pairing_code: None,
        last_prop_hash: None,
        routing_info: None,
        me: None,
        account: None,
        signal_identities: Vec::new(),
        platform: None,
        last_account_sync_timestamp: None,
        my_app_state_key_id: None,
    }
}
