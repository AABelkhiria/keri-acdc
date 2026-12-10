# keri-acdc

ACDC credentials in Rust: the credential container and its self-addressing identifiers, the `iss`
and `rev` transaction events that record a credential's status, the seal and interaction event
that anchor them in the issuer's key event log, the CESR attachments that chain each artifact to
the next, and the five IPEX messages that disclose a credential. The behavior and wire bytes match
[signify-ts](https://github.com/WebOfTrust/signify-ts), checked against fixtures it generates.

A received credential is read with `Credential::parse` and checked with `verify`: its status,
the credentials its edges point to, and its schema. These port
[keripy](https://github.com/WebOfTrust/keripy)'s verifier and are checked against it.

Extracted from the signify-rs project.

## Modules

| Module | Purpose |
|---|---|
| `credential` | The credential container, its attribute block, the registry identifier, and the two SAIDs that give a credential its identity |
| `issuance` | The `iss` transaction event, the credential's attachment, and the artifacts of one issuance |
| `revocation` | The `rev` transaction event and the artifacts of one revocation |
| `transaction` | What both share: the transaction seal, the unsigned interaction event anchoring it, and the signed anchor |
| `ipex` | The `apply`, `offer`, `agree`, `grant` and `admit` exchange messages, the disclosure a grant carries, and the signed message |
| `schema` | A credential's schema, a JSON Schema named by its SAID; with the `json-schema` feature it validates JSON |
| `verify` | The checks on a received credential: status, chain and, with the `json-schema` feature, schema |
| `error` | The transaction and IPEX errors |

Everything here is built unsigned and verified by bytes. Signing is the caller's, with whatever
holds its keys: `SignedAnchor` and `SignedIpexMessage` carry the result. Key management, the
client's identity and the KERIA agent model are not here; neither is submitting anything to an
agent.

The checks in `verify` run over what the caller holds:

```rust
use keri_acdc::credential::Credential;
use keri_acdc::verify::{self, CredentialSource, StatusSource, VerifyError};

fn received<K>(raw: &[u8], known: &K) -> Result<Option<Credential>, Box<dyn std::error::Error>>
where
    K: StatusSource + CredentialSource,
{
    let credential = Credential::parse(raw)?;
    let checked = verify::status(&credential, known).and_then(|()| verify::chain(&credential, known, known));
    match checked {
        Ok(()) => Ok(Some(credential)),
        Err(error) if error.is_waiting() => Ok(None), // offer again once more is known
        Err(error) => Err(error.into()),
    }
}
```

`verify::schema` needs the `json-schema` feature, which adds the
[jsonschema](https://crates.io/crates/jsonschema) crate. A schema's remote references are never
fetched.

Nothing in this crate reads a clock or a random source: timestamps and nonces are inputs, so every
artifact is reproducible.

## Use

```bash
cargo add keri-acdc
```

```rust
use keri_acdc::credential::{CredentialAttributes, CredentialBuilder, RegistryIdentifier};
use keri_acdc::issuance::IssuanceEvent;
use keri_acdc::transaction::{AnchorState, anchor_event};
use keri_protocol::prefix::IdentifierPrefix;
use keri_protocol::said::Said;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let issuer = IdentifierPrefix::from_qb64("EMQQpnSkgfUOgWdzQTWfrgiVHKIDAhvAZIPQ6z3EAfz1")?;
    let credential = CredentialBuilder::new(
        issuer.clone(),
        RegistryIdentifier::from_qb64("EGK216v1yguLfex4YRFnG7k1sXRjh3OKY7QqzdKsx7df")?,
        Said::from_qb64("EBfdlu8R27Fbx-ehrqwImnK-8Cm79sqbAQ4MmvEAYqao")?,
        CredentialAttributes::new("2023-08-23T15:16:07.553000+00:00".parse()?)
            .issuee(&IdentifierPrefix::from_qb64("EKvn1M6shPLnXTb47bugVJblKMuWC0TcLIePP8p98Bby")?)?
            .timestamp()?
            .text("LEI", "5493001KJTIIGC8Y1R17")?,
    )
    .build()?;

    // The issuance event the pinned signify-ts unit test publishes.
    let issuance = IssuanceEvent::for_credential(&credential)?;
    assert_eq!(issuance.said().qb64()?, "ENf3IEYwYtFmlq5ZzoI-zFzeR7E3ZNRN2YH_0KAFbdJW");

    // The issuer anchors it one event past its current key state, then signs that event.
    let state = AnchorState::new(issuer, 0, Said::from_qb64("EMwcsEMUEruPXVwPCW7zmqmN8m0I3CihxolBm-RDrsJo")?);
    let anchor = anchor_event(&state, &issuance.seal())?;
    assert_eq!(anchor.sequence_number(), 1);
    Ok(())
}
```

## Prerequisites

- Rust 1.97 or newer (`rustup` installs the toolchain pinned in `rust-toolchain.toml`).
- Nightly Rust and `cargo-fuzz`, only for fuzzing.
- Node 22 or newer and `git`, only to regenerate the signify-ts fixtures.
- [uv](https://docs.astral.sh/uv/) and libsodium, only to regenerate the keripy fixtures.

## Build and test

```bash
cargo fmt --all -- --check
cargo clippy --all-targets --all-features
cargo test --all-features
cargo deny check
```

## Reference fixtures

`fixtures/` holds the expected outputs. Three groups are generated by signify-ts at the commit
pinned in `tools/reference-vectors/package.json`. Tests read the fixtures and never need Node or
the network. Each fixture directory has a README with its provenance.

```bash
npm ci --prefix tools/reference-vectors
npm run --prefix tools/reference-vectors check      # regenerate and fail if anything changed
npm run --prefix tools/reference-vectors generate   # regenerate after an intended change
```

The generators read the reference's own TypeScript as well as running its compiled code, and the
npm package ships only the compiled half, so the first run checks the pinned commit out shallowly
into `tools/reference-vectors/.signify-ts/`, which is ignored by git.

`fixtures/verifier-keripy` is generated by keripy at the commit pinned in
`tools/keripy-vectors/pyproject.toml`:

```bash
uv sync --locked --project tools/keripy-vectors
uv run --project tools/keripy-vectors python tools/keripy-vectors/verifier_keripy.py --check
```

## Fuzzing

```bash
cargo +nightly fuzz list
cargo +nightly fuzz run credential
```

## License

Either of

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE))
- MIT license ([LICENSE-MIT](LICENSE-MIT))

at your option. Contributions are dual licensed the same way unless you say otherwise.
