#![no_main]

//! Fuzzes reading a credential: nothing panics, and what is accepted is the bytes given, with
//! both identifiers verifying and a builder's bounds respected.

use keri_acdc::credential::{Credential, MAX_NONCE_BYTES};
use keri_protocol::said::{DEFAULT_SAID_LABEL, SaidVerification};
use libfuzzer_sys::fuzz_target;

const BASE: &[u8] = br#"{"v":"ACDC10JSON000197_","d":"EMwcsEMUEruPXVwPCW7zmqmN8m0I3CihxolBm-RDrsJo","i":"EMQQpnSkgfUOgWdzQTWfrgiVHKIDAhvAZIPQ6z3EAfz1","ri":"EGK216v1yguLfex4YRFnG7k1sXRjh3OKY7QqzdKsx7df","s":"EBfdlu8R27Fbx-ehrqwImnK-8Cm79sqbAQ4MmvEAYqao","a":{"d":"EK0GOjijKd8_RLYz9qDuuG29YbbXjU8yJuTQanf07b6P","i":"EKvn1M6shPLnXTb47bugVJblKMuWC0TcLIePP8p98Bby","dt":"2023-08-23T15:16:07.553000+00:00","LEI":"5493001KJTIIGC8Y1R17"}}"#;

fn check(bytes: &[u8]) {
    let Ok(credential) = Credential::parse(bytes) else {
        return;
    };
    assert_eq!(credential.raw(), bytes);
    let sad = credential.sad();
    let policy = SaidVerification::strict();
    assert!(credential.said().verify(sad, DEFAULT_SAID_LABEL, policy).is_ok());
    let attributes = credential.attributes();
    assert!(attributes.is_some_and(|block| {
        credential
            .attributes_said()
            .verify(block, DEFAULT_SAID_LABEL, SaidVerification::strict())
            .is_ok()
    }));
    assert!(
        sad.get_text("u")
            .is_none_or(|nonce| !nonce.is_empty() && nonce.len() <= MAX_NONCE_BYTES)
    );
    assert!(Credential::parse(credential.raw()).is_ok_and(|again| again == credential));
}

fuzz_target!(|data: &[u8]| {
    assert!(Credential::parse(BASE).is_ok());
    check(data);
    // A real credential with bytes overwritten.
    let mut bytes = BASE.to_vec();
    for change in data.chunks_exact(3) {
        let &[high, low, byte] = change else { continue };
        let position = usize::from(u16::from_be_bytes([high, low])) % bytes.len();
        if let Some(slot) = bytes.get_mut(position) {
            *slot = byte;
        }
    }
    check(&bytes);
});
