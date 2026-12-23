use crate::defaults::{
    ConnectionConfig, KEY_BUNDLE_TYPE, WA_ADV_ACCOUNT_SIG_PREFIX, WA_ADV_DEVICE_SIG_PREFIX,
    WA_ADV_HOSTED_ACCOUNT_SIG_PREFIX, WA_CERT_DETAILS,
};
use crate::error::{BugleysError, Result};
use crate::types::{AccountDetails, AuthenticationCreds, KeyPair};
use crate::utils::crypto::{md5, Curve};
use crate::utils::generics::encode_big_endian;
use crate::utils::proto_wire::{bytes_field, read_fields, string_field, varint_field, WireValue};
use crate::wa_binary::{
    get_binary_node_child, jid_decode, BinaryNode, BinaryNodeContent, S_WHATSAPP_NET,
};
use base64::Engine;

pub struct CertificateRoot<'a> {
    pub public_key: &'a [u8],
    pub serial: u32,
}

impl<'a> Default for CertificateRoot<'a> {
    fn default() -> Self {
        Self {
            public_key: &WA_CERT_DETAILS.public_key,
            serial: WA_CERT_DETAILS.serial,
        }
    }
}

struct ParsedCert<'a> {
    serial: u32,
    issuer_serial: u32,
    key: &'a [u8],
    details: &'a [u8],
    signature: &'a [u8],
}

fn parse_noise_cert<'a>(bytes: &'a [u8], name: &str) -> Result<ParsedCert<'a>> {
    let mut details = None;
    let mut signature = None;
    for f in read_fields(bytes)? {
        match (f.field, f.value) {
            (1, WireValue::Bytes(b)) => details = Some(b),
            (2, WireValue::Bytes(b)) => signature = Some(b),
            _ => {}
        }
    }
    let details = details
        .filter(|b| !b.is_empty())
        .ok_or_else(|| BugleysError::boom(400, format!("invalid noise {name} certificate")))?;
    let signature = signature
        .filter(|b| !b.is_empty())
        .ok_or_else(|| BugleysError::boom(400, format!("invalid noise {name} certificate")))?;

    let mut serial = None;
    let mut issuer_serial = None;
    let mut key = None;
    for f in read_fields(details)? {
        match (f.field, f.value) {
            (1, WireValue::Varint(v)) => serial = Some(v as u32),
            (2, WireValue::Varint(v)) => issuer_serial = Some(v as u32),
            (3, WireValue::Bytes(b)) => key = Some(b),
            _ => {}
        }
    }
    let serial = serial.ok_or_else(|| {
        BugleysError::boom(
            400,
            format!("noise {name} certificate is missing its serial"),
        )
    })?;
    let issuer_serial = issuer_serial.ok_or_else(|| {
        BugleysError::boom(
            400,
            format!("noise {name} certificate is missing its issuer serial"),
        )
    })?;
    let key = key.filter(|k| !k.is_empty()).ok_or_else(|| {
        BugleysError::boom(400, format!("noise {name} certificate is missing its key"))
    })?;

    Ok(ParsedCert {
        serial,
        issuer_serial,
        key,
        details,
        signature,
    })
}

/// Verifies the Noise server certificate chain (root -> intermediate -> leaf)
/// and checks that the leaf key matches the handshake server static key.
pub fn verify_noise_certificate_chain(
    cert_chain: &[u8],
    server_static_key: &[u8],
    root: CertificateRoot<'_>,
) -> Result<()> {
    let mut leaf_bytes = None;
    let mut intermediate_bytes = None;
    for f in read_fields(cert_chain)? {
        match (f.field, f.value) {
            (1, WireValue::Bytes(b)) => leaf_bytes = Some(b),
            (2, WireValue::Bytes(b)) => intermediate_bytes = Some(b),
            _ => {}
        }
    }
    let intermediate = parse_noise_cert(
        intermediate_bytes
            .ok_or_else(|| BugleysError::boom(400, "invalid noise certificate chain"))?,
        "intermediate",
    )?;
    if intermediate.issuer_serial != root.serial {
        return Err(BugleysError::boom(
            400,
            "noise intermediate certificate was not issued by the root",
        ));
    }
    if !Curve::verify(
        root.public_key,
        intermediate.details,
        intermediate.signature,
    ) {
        return Err(BugleysError::boom(
            400,
            "noise intermediate certificate signature invalid",
        ));
    }

    let leaf = parse_noise_cert(
        leaf_bytes.ok_or_else(|| BugleysError::boom(400, "invalid noise certificate chain"))?,
        "leaf",
    )?;
    if leaf.issuer_serial != intermediate.serial {
        return Err(BugleysError::boom(
            400,
            "noise leaf certificate was not issued by the intermediate",
        ));
    }
    if !Curve::verify(intermediate.key, leaf.details, leaf.signature) {
        return Err(BugleysError::boom(
            400,
            "noise certificate signature invalid",
        ));
    }
    if leaf.key != server_static_key {
        return Err(BugleysError::boom(
            400,
            "noise leaf certificate key does not match the server static key",
        ));
    }
    Ok(())
}

fn encode_user_agent(config: &ConnectionConfig) -> Vec<u8> {
    let mut app_version = Vec::new();
    app_version.extend_from_slice(&varint_field(1, u64::from(config.version[0])));
    app_version.extend_from_slice(&varint_field(2, u64::from(config.version[1])));
    app_version.extend_from_slice(&varint_field(3, u64::from(config.version[2])));

    let is_android = config.browser[1].to_ascii_lowercase().contains("android");
    let platform = if is_android { 0u64 } else { 14u64 }; // ANDROID=0, WEB=14

    let mut ua = Vec::new();
    ua.extend_from_slice(&varint_field(1, platform));
    ua.extend_from_slice(&bytes_field(2, &app_version));
    ua.extend_from_slice(&string_field(3, "000")); // mcc
    ua.extend_from_slice(&string_field(4, "000")); // mnc
    ua.extend_from_slice(&string_field(5, "0.1")); // osVersion
    ua.extend_from_slice(&string_field(7, "Desktop")); // device
    ua.extend_from_slice(&string_field(8, "0.1")); // osBuildNumber
    ua.extend_from_slice(&varint_field(10, 0)); // RELEASE=0
    ua.extend_from_slice(&string_field(11, "en")); // localeLanguageIso6391
    ua.extend_from_slice(&string_field(12, &config.country_code));
    ua
}

fn encode_web_info(config: &ConnectionConfig) -> Vec<u8> {
    let sub_platform = if config.sync_full_history
        && config.browser[0] == "Windows"
        && config.browser[1] == "Desktop"
    {
        5u64 // WIN_HYBRID
    } else {
        0u64 // WEB_BROWSER
    };
    varint_field(4, sub_platform)
}

fn encode_base_client_payload(config: &ConnectionConfig) -> Vec<u8> {
    let mut payload = Vec::new();
    payload.extend_from_slice(&bytes_field(5, &encode_user_agent(config)));
    if !config.browser[1].to_ascii_lowercase().contains("android") {
        payload.extend_from_slice(&bytes_field(6, &encode_web_info(config)));
    }
    payload.extend_from_slice(&varint_field(12, 1)); // connectType: WIFI_UNKNOWN
    payload.extend_from_slice(&varint_field(13, 1)); // connectReason: USER_ACTIVATED
    payload
}

/// Generates a wire-encoded `ClientPayload` for logging into an already-paired session.
pub fn generate_login_payload(user_jid: &str, config: &ConnectionConfig) -> Result<Vec<u8>> {
    let decoded = jid_decode(user_jid)
        .ok_or_else(|| BugleysError::InvalidArgument(format!("invalid user jid: {user_jid}")))?;
    let username = decoded.user.parse::<u64>().map_err(|_| {
        BugleysError::InvalidArgument(format!("non-numeric user id: {}", decoded.user))
    })?;
    let mut payload = varint_field(1, username);
    payload.extend_from_slice(&varint_field(3, 1));
    payload.extend_from_slice(&encode_base_client_payload(config)); // passive = true
    payload.extend_from_slice(&varint_field(18, u64::from(decoded.device.unwrap_or(0))));
    payload.extend_from_slice(&varint_field(33, 1)); // pull = true
    payload.extend_from_slice(&varint_field(41, 0)); // lidDbMigrated = false
    Ok(payload)
}

/// Generates a wire-encoded `ClientPayload` for registering/pairing a new companion device.
pub fn generate_registration_payload(
    creds: &AuthenticationCreds,
    config: &ConnectionConfig,
) -> Vec<u8> {
    let version_str = format!(
        "{}.{}.{}",
        config.version[0], config.version[1], config.version[2]
    );
    let build_hash = md5(version_str.as_bytes());

    let mut device_props_version = Vec::new();
    device_props_version.extend_from_slice(&varint_field(1, 10));
    device_props_version.extend_from_slice(&varint_field(2, 15));
    device_props_version.extend_from_slice(&varint_field(3, 7));

    let mut device_props = Vec::new();
    device_props.extend_from_slice(&string_field(1, &config.browser[0]));
    device_props.extend_from_slice(&bytes_field(2, &device_props_version));
    let platform = crate::utils::browser_utils::get_platform_id(&config.browser[1]);
    device_props.extend_from_slice(&varint_field(3, platform.parse().unwrap_or(1)));
    device_props.extend_from_slice(&varint_field(4, u64::from(config.sync_full_history)));
    let mut history = varint_field(3, 10240);
    for field in [4, 6, 7, 8, 9, 10, 11, 12, 14, 15] {
        history.extend(varint_field(field, u64::from(field != 6)));
    }
    device_props.extend(bytes_field(5, &history));

    let mut pairing = Vec::new();
    pairing.extend_from_slice(&bytes_field(
        1,
        &encode_big_endian(u64::from(creds.registration_id), 4),
    ));
    pairing.extend_from_slice(&bytes_field(2, KEY_BUNDLE_TYPE));
    pairing.extend_from_slice(&bytes_field(3, &creds.signed_identity_key.public));
    pairing.extend_from_slice(&bytes_field(
        4,
        &encode_big_endian(u64::from(creds.signed_pre_key.key_id), 3),
    ));
    pairing.extend_from_slice(&bytes_field(5, &creds.signed_pre_key.key_pair.public));
    pairing.extend_from_slice(&bytes_field(6, &creds.signed_pre_key.signature));
    pairing.extend_from_slice(&bytes_field(7, &build_hash));
    pairing.extend_from_slice(&bytes_field(8, &device_props));

    let mut payload = varint_field(3, 0);
    payload.extend_from_slice(&encode_base_client_payload(config)); // passive = false
    payload.extend_from_slice(&bytes_field(19, &pairing));
    payload.extend_from_slice(&varint_field(33, 0)); // pull = false
    payload
}

pub struct PairingResult {
    pub account: AccountDetails,
    pub jid: String,
    pub lid: Option<String>,
    pub biz_name: Option<String>,
    pub platform: Option<String>,
    pub reply: BinaryNode,
}

/// Validates a `pair-success` stanza, verifies the ADV HMAC and account signature,
/// signs the device identity, and returns the `pair-device-sign` reply IQ stanza.
pub fn configure_successful_pairing(
    stanza: &BinaryNode,
    adv_secret_key_b64: &str,
    signed_identity_key: &KeyPair,
) -> Result<PairingResult> {
    let msg_id = stanza
        .attr("id")
        .ok_or_else(|| BugleysError::boom(400, "Missing id in pair-success stanza"))?;
    let pair_success = get_binary_node_child(stanza, "pair-success")
        .ok_or_else(|| BugleysError::boom(400, "Missing pair-success node"))?;
    let device_identity_node = get_binary_node_child(pair_success, "device-identity")
        .ok_or_else(|| BugleysError::boom(400, "Missing device-identity in pair success node"))?;
    let device_node = get_binary_node_child(pair_success, "device")
        .ok_or_else(|| BugleysError::boom(400, "Missing device in pair success node"))?;
    let biz_name = get_binary_node_child(pair_success, "biz")
        .and_then(|b| b.attr("name").map(ToString::to_string));
    let platform = get_binary_node_child(pair_success, "platform")
        .and_then(|p| p.attr("name").map(ToString::to_string));

    let jid = device_node
        .attr("jid")
        .ok_or_else(|| BugleysError::boom(400, "Missing jid in pair-success device node"))?
        .to_string();
    let lid = device_node.attr("lid").map(ToString::to_string);

    let raw_bytes = match &device_identity_node.content {
        Some(BinaryNodeContent::Bytes(b)) => b.as_slice(),
        _ => return Err(BugleysError::boom(400, "Invalid device-identity content")),
    };

    let mut details = None;
    let mut hmac = None;
    let mut account_type = 0u64;
    for f in read_fields(raw_bytes)? {
        match (f.field, f.value) {
            (1, WireValue::Bytes(b)) => details = Some(b),
            (2, WireValue::Bytes(b)) => hmac = Some(b),
            (3, WireValue::Varint(v)) => account_type = v,
            _ => {}
        }
    }
    let details = details.ok_or_else(|| BugleysError::boom(400, "Missing ADV details"))?;
    let hmac = hmac.ok_or_else(|| BugleysError::boom(400, "Missing ADV hmac"))?;
    let adv_key = base64::engine::general_purpose::STANDARD
        .decode(adv_secret_key_b64)
        .map_err(|e| BugleysError::Crypto(format!("invalid base64 advSecretKey: {e}")))?;

    let mut hmac_input = Vec::new();
    if account_type == 1 {
        hmac_input.extend_from_slice(WA_ADV_HOSTED_ACCOUNT_SIG_PREFIX);
    }
    hmac_input.extend_from_slice(details);
    use hmac::{Hmac, Mac};
    let mut verifier = Hmac::<sha2::Sha256>::new_from_slice(&adv_key)
        .map_err(|_| BugleysError::Crypto("Invalid ADV key".into()))?;
    verifier.update(&hmac_input);
    if verifier.verify_slice(hmac).is_err() {
        return Err(BugleysError::boom(400, "Invalid account signature"));
    }

    let mut device_details = None;
    let mut account_sig_key = None;
    let mut account_sig = None;
    for f in read_fields(details)? {
        match (f.field, f.value) {
            (1, WireValue::Bytes(b)) => device_details = Some(b),
            (2, WireValue::Bytes(b)) => account_sig_key = Some(b),
            (3, WireValue::Bytes(b)) => account_sig = Some(b),
            _ => {}
        }
    }
    let device_details =
        device_details.ok_or_else(|| BugleysError::boom(400, "Missing device details"))?;
    let account_sig_key =
        account_sig_key.ok_or_else(|| BugleysError::boom(400, "Missing accountSignatureKey"))?;
    let account_sig =
        account_sig.ok_or_else(|| BugleysError::boom(400, "Missing accountSignature"))?;

    let mut key_index = 0;
    let mut device_type = 0;
    for field in read_fields(device_details)? {
        match (field.field, field.value) {
            (3, WireValue::Varint(index)) => key_index = index,
            (5, WireValue::Varint(kind)) => device_type = kind,
            _ => {}
        }
    }
    let mut acct_msg = Vec::new();
    acct_msg.extend_from_slice(if device_type == 1 {
        WA_ADV_HOSTED_ACCOUNT_SIG_PREFIX
    } else {
        WA_ADV_ACCOUNT_SIG_PREFIX
    });
    acct_msg.extend_from_slice(device_details);
    acct_msg.extend_from_slice(&signed_identity_key.public);

    if !Curve::verify(account_sig_key, &acct_msg, account_sig) {
        return Err(BugleysError::boom(
            400,
            "Failed to verify account signature",
        ));
    }

    let mut device_msg = Vec::new();
    device_msg.extend_from_slice(WA_ADV_DEVICE_SIG_PREFIX);
    device_msg.extend_from_slice(device_details);
    device_msg.extend_from_slice(&signed_identity_key.public);
    device_msg.extend_from_slice(account_sig_key);
    let device_sig = Curve::sign(&signed_identity_key.private, &device_msg)?;

    let account = AccountDetails {
        details: Some(device_details.to_vec()),
        account_signature_key: Some(account_sig_key.to_vec()),
        account_signature: Some(account_sig.to_vec()),
        device_signature: Some(device_sig),
    };

    let encoded_identity = encode_signed_device_identity(&account, false)?;
    let reply = BinaryNode::new("iq")
        .with_attr("to", S_WHATSAPP_NET)
        .with_attr("type", "result")
        .with_attr("id", msg_id)
        .with_children(vec![BinaryNode::new("pair-device-sign").with_children(
            vec![BinaryNode::new("device-identity")
                .with_attr("key-index", key_index.to_string())
                .with_bytes(encoded_identity)],
        )]);

    Ok(PairingResult {
        account,
        jid,
        lid,
        biz_name,
        platform,
        reply,
    })
}

pub fn encode_signed_device_identity(
    account: &AccountDetails,
    include_signature_key: bool,
) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    if let Some(d) = &account.details {
        out.extend_from_slice(&bytes_field(1, d));
    }
    if include_signature_key {
        if let Some(k) = &account.account_signature_key {
            out.extend_from_slice(&bytes_field(2, k));
        }
    }
    if let Some(s) = &account.account_signature {
        out.extend_from_slice(&bytes_field(3, s));
    }
    if let Some(ds) = &account.device_signature {
        out.extend_from_slice(&bytes_field(4, ds));
    }
    Ok(out)
}
