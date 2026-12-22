//! Release verification tests. Every key is generated here for the test and thrown away; no private
//! key is checked in (P1-PACKAGING).

use std::io::Cursor;

use super::*;

/// A throwaway minisign key pair, as `minisign -G` would make. Shared with the updater's tests.
pub(crate) struct TestKey {
    pair: minisign::KeyPair,
}

impl TestKey {
    pub(crate) fn generate() -> Self {
        Self {
            // Ed25519 explicitly: minisign 0.11 defaults to SLH-DSA, and our release keys are Ed25519.
            pair: minisign::KeyPair::generate_unencrypted_keypair(minisign::KeyAlgorithm::Ed25519)
                .expect("generate a key"),
        }
    }

    /// The `.pub` file text.
    fn pub_file(&self) -> String {
        self.pair.pk.to_box().expect("public key box").into_string()
    }

    /// A `.minisig` over `data` (pre-hashed, as minisign signs by default).
    pub(crate) fn sign(&self, data: &[u8]) -> Vec<u8> {
        minisign::sign(
            Some(&self.pair.pk),
            &self.pair.sk,
            Cursor::new(data),
            Some("timestamp:1767268800\tfile:fleet-agent-1.2.3-x86_64-unknown-linux-musl.manifest.json hashed"),
            None,
        )
        .expect("sign")
        .into_string()
        .into_bytes()
    }

    pub(crate) fn release_key(&self, role: KeyRole) -> ReleaseKey {
        ReleaseKey {
            role,
            key: parse_key_file(&self.pub_file()).unwrap().unwrap(),
        }
    }
}

/// A post-quantum key's `.pub` text and its valid signature over `manifest_for(BINARY, "1.2.3")`. No
/// release uses this algorithm. Made once, because signing takes seconds in a test build.
pub(crate) static SLH_DSA: std::sync::LazyLock<(String, Vec<u8>)> =
    std::sync::LazyLock::new(|| {
        let key = TestKey {
            pair: minisign::KeyPair::generate_unencrypted_keypair(minisign::KeyAlgorithm::SlhDsa)
                .expect("generate a key"),
        };
        (key.pub_file(), key.sign(&manifest_for(BINARY, "1.2.3")))
    });

pub(crate) const BINARY: &[u8] = b"\x7fELF not really a binary, but bytes to check";

/// A manifest for `binary` as the release workflow writes it.
pub(crate) fn manifest_for(binary: &[u8], version: &str) -> Vec<u8> {
    let sha = hex(ring::digest::digest(&ring::digest::SHA256, binary).as_ref());
    format!(
        "{{\"format\":\"{MANIFEST_FORMAT}\",\"version\":\"{version}\",\"target\":\"{TARGET}\",\"sha256\":\"{sha}\",\"size\":{}}}\n",
        binary.len()
    )
    .into_bytes()
}

#[test]
fn a_release_signed_by_the_current_key_verifies() {
    let key = TestKey::generate();
    let manifest = manifest_for(BINARY, "1.2.3");
    let verified = verify_manifest(
        &manifest,
        &key.sign(&manifest),
        &[key.release_key(KeyRole::Current)],
    )
    .expect("verifies");
    assert_eq!(verified.key, KeyRole::Current);
    assert_eq!(verified.manifest.version, semver::Version::new(1, 2, 3));
    assert_eq!(verified.manifest.target, TARGET);
    assert_eq!(verified.manifest.size, BINARY.len() as u64);
    assert_eq!(check_binary(&verified.manifest, BINARY).unwrap(), Ok(()));
}

#[test]
fn a_release_signed_by_the_next_key_verifies_during_a_rotation() {
    let (current, next) = (TestKey::generate(), TestKey::generate());
    let keys = [
        current.release_key(KeyRole::Current),
        next.release_key(KeyRole::Next),
    ];
    let manifest = manifest_for(BINARY, "2.0.0");
    let verified = verify_manifest(&manifest, &next.sign(&manifest), &keys).unwrap();
    assert_eq!(verified.key, KeyRole::Next);
    let verified = verify_manifest(&manifest, &current.sign(&manifest), &keys).unwrap();
    assert_eq!(verified.key, KeyRole::Current);
}

#[test]
fn a_signature_by_an_unknown_key_is_refused() {
    let (trusted, other) = (TestKey::generate(), TestKey::generate());
    let manifest = manifest_for(BINARY, "1.2.3");
    assert_eq!(
        verify_manifest(
            &manifest,
            &other.sign(&manifest),
            &[trusted.release_key(KeyRole::Current)]
        ),
        Err(Refusal::UnknownKey)
    );
}

#[test]
fn a_tampered_manifest_is_refused() {
    let key = TestKey::generate();
    let keys = [key.release_key(KeyRole::Current)];
    let manifest = manifest_for(BINARY, "1.2.3");
    let signature = key.sign(&manifest);
    // Same length, different version: the signature no longer matches.
    let tampered = String::from_utf8(manifest.clone())
        .unwrap()
        .replace("1.2.3", "9.2.3");
    assert_eq!(
        verify_manifest(tampered.as_bytes(), &signature, &keys),
        Err(Refusal::BadSignature)
    );
    // Even trailing whitespace changes the signed bytes.
    let mut padded = manifest.clone();
    padded.push(b' ');
    assert_eq!(
        verify_manifest(&padded, &signature, &keys),
        Err(Refusal::BadSignature)
    );
}

#[test]
fn a_signature_with_a_modified_trusted_comment_is_refused() {
    // minisign's global signature covers the trusted comment.
    let key = TestKey::generate();
    let manifest = manifest_for(BINARY, "1.2.3");
    let signature = String::from_utf8(key.sign(&manifest)).unwrap();
    let modified = signature.replace("timestamp:1767268800", "timestamp:1767268801");
    assert_ne!(modified, signature);
    assert_eq!(
        verify_manifest(
            &manifest,
            modified.as_bytes(),
            &[key.release_key(KeyRole::Current)]
        ),
        Err(Refusal::BadSignature)
    );
}

#[test]
fn malformed_signatures_are_refused() {
    let key = TestKey::generate();
    let keys = [key.release_key(KeyRole::Current)];
    let manifest = manifest_for(BINARY, "1.2.3");
    for junk in [
        &b""[..],
        b"not a signature",
        b"\xff\xfe",
        b"untrusted comment: x\nAAAA\ntrusted comment: y\nAAAA\n",
    ] {
        assert_eq!(
            verify_manifest(&manifest, junk, &keys),
            Err(Refusal::MalformedSignature),
            "{junk:?}"
        );
    }
}

/// minisign's published legacy (not pre-hashed) signature over "test", and the key that made it.
const LEGACY_PUB: &str = "untrusted comment: minisign public key E7620F1842B4E81F\nRWQf6LRCGA9i53mlYecO4IzT51TGPpvWucNSCh1CBM0QTaLn73Y7GFO3\n";
const LEGACY_SIG: &str = "untrusted comment: signature from minisign secret key\n\
RWQf6LRCGA9i59SLOFxz6NxvASXDJeRtuZykwQepbDEGt87ig1BNpWaVWuNrm73YiIiJbq71Wi+dP9eKL8OC351vwIasSSbXxwA=\n\
trusted comment: timestamp:1555779966\tfile:test\n\
QtKMXWyYcwdpZAlPF7tE2ENJkRd1ujvKjlj1m9RtHTBnZPa5WKU5uWRs5GoP5M/VqE81QFuMKI5k/SfNQUaOAA==\n";

/// `text` with the header (algorithm, key id) of its base64 line replaced by `header`'s own.
fn with_header(text: &str, header: &[u8; 10]) -> String {
    const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut lines: Vec<String> = text.lines().map(str::to_owned).collect();
    let decode = |c: u8| B64.iter().position(|b| *b == c).unwrap() as u32;
    // 16 characters are 12 bytes: the header, and two bytes of what follows, which stay.
    let mut head = [0u8; 12];
    for (chars, bytes) in lines[1].as_bytes()[..16].chunks(4).zip(head.chunks_mut(3)) {
        let n = chars.iter().fold(0, |n, c| n << 6 | decode(*c));
        bytes.copy_from_slice(&n.to_be_bytes()[1..]);
    }
    head[..10].copy_from_slice(header);
    let encoded: String = head
        .chunks(3)
        .flat_map(|b| {
            let n = u32::from_be_bytes([0, b[0], b[1], b[2]]);
            [18, 12, 6, 0].map(|shift| B64[(n >> shift & 63) as usize] as char)
        })
        .collect();
    lines[1].replace_range(..16, &encoded);
    lines.join("\n") + "\n"
}

fn header_of(text: &str) -> [u8; 10] {
    let header = Header::read(text.lines().nth(1).unwrap()).unwrap();
    let mut bytes = [0; 10];
    bytes[..2].copy_from_slice(&header.algorithm);
    bytes[2..].copy_from_slice(&header.key_id);
    bytes
}

#[test]
fn a_post_quantum_signature_is_refused_by_name_whatever_key_it_names() {
    let (current, next) = (TestKey::generate(), TestKey::generate());
    let keys = [
        current.release_key(KeyRole::Current),
        next.release_key(KeyRole::Next),
    ];
    let manifest = manifest_for(BINARY, "1.2.3");
    let (slh_pub, signature) = &*SLH_DSA;
    let signature = std::str::from_utf8(signature).unwrap();
    // It is a good signature by its own key: only its algorithm is refused.
    PublicKey::decode(slh_pub)
        .unwrap()
        .verify(&manifest, &Signature::decode(signature).unwrap(), false)
        .unwrap();
    let refusal = Refusal::UnsupportedAlgorithm("SLH-DSA (post-quantum)".into());
    let refused = Err(refusal.clone());
    assert_eq!(
        verify_manifest(&manifest, signature.as_bytes(), &keys),
        refused
    );
    // Naming one of our keys changes nothing.
    for key in [&current, &next] {
        let mut header = header_of(&key.pub_file());
        header[..2].copy_from_slice(b"SL");
        let ours = with_header(signature, &header);
        assert_eq!(verify_manifest(&manifest, ours.as_bytes(), &keys), refused);
    }
    let text = refusal.to_string();
    assert!(
        text.contains("SLH-DSA") && !text.contains("legacy"),
        "{text}"
    );
}

#[test]
fn an_algorithm_the_library_does_not_know_is_named_safely() {
    let key = TestKey::generate();
    let keys = [key.release_key(KeyRole::Current)];
    let manifest = manifest_for(BINARY, "1.2.3");
    let signature = String::from_utf8(key.sign(&manifest)).unwrap();
    for (code, name) in [(b"XY", "\"XY\""), (b"\x1b\n", "\"\\x1b\\n\"")] {
        let mut header = header_of(&signature);
        header[..2].copy_from_slice(code);
        assert_eq!(
            verify_manifest(
                &manifest,
                with_header(&signature, &header).as_bytes(),
                &keys
            ),
            Err(Refusal::UnsupportedAlgorithm(format!(
                "an unknown algorithm {name}"
            )))
        );
    }
}

#[test]
fn a_legacy_signature_is_refused_as_legacy_by_either_key() {
    let other = TestKey::generate();
    let other_pub = other.pub_file();
    for (current, next) in [(LEGACY_PUB, &*other_pub), (&*other_pub, LEGACY_PUB)] {
        let keys = keys_from(current, next).unwrap();
        assert_eq!(
            verify_manifest(b"test", LEGACY_SIG.as_bytes(), &keys),
            Err(Refusal::LegacySignature)
        );
    }
    // By a key this agent does not have, that is the reason, as before.
    assert_eq!(
        verify_manifest(
            b"test",
            LEGACY_SIG.as_bytes(),
            &[other.release_key(KeyRole::Current)]
        ),
        Err(Refusal::UnknownKey)
    );
    // Relabelled as pre-hashed, it is not a valid signature.
    let mut header = header_of(LEGACY_SIG);
    header[..2].copy_from_slice(b"ED");
    assert_eq!(
        verify_manifest(
            b"test",
            with_header(LEGACY_SIG, &header).as_bytes(),
            &keys_from(LEGACY_PUB, "").unwrap()
        ),
        Err(Refusal::BadSignature)
    );
}

#[test]
fn a_file_tampered_with_after_the_second_key_signed_it_is_refused() {
    let (current, next) = (TestKey::generate(), TestKey::generate());
    let keys = [
        current.release_key(KeyRole::Current),
        next.release_key(KeyRole::Next),
    ];
    let manifest = manifest_for(BINARY, "1.2.3");
    let mut tampered = manifest.clone();
    tampered[40] ^= 1;
    for key in [&current, &next] {
        let signature = key.sign(&manifest);
        assert!(verify_manifest(&manifest, &signature, &keys).is_ok());
        // Whichever key comes first, and however many follow it.
        assert_eq!(
            verify_manifest(&tampered, &signature, &keys),
            Err(Refusal::BadSignature)
        );
    }
    // A trusted key's signature that claims to be the other key's is not valid either.
    let signature = String::from_utf8(next.sign(&manifest)).unwrap();
    let mut header = header_of(&current.pub_file());
    header[..2].copy_from_slice(b"ED");
    assert_eq!(
        verify_manifest(
            &manifest,
            with_header(&signature, &header).as_bytes(),
            &keys
        ),
        Err(Refusal::BadSignature)
    );
}

#[test]
fn a_valid_signature_in_an_oversized_file_is_still_refused() {
    // More is read since #450, to name a post-quantum signature; no more is accepted.
    let key = TestKey::generate();
    let keys = [key.release_key(KeyRole::Current)];
    let manifest = manifest_for(BINARY, "1.2.3");
    let mut signature = key.sign(&manifest);
    signature.resize(MAX_SIGNATURE_BYTES as usize, b'\n');
    assert!(verify_manifest(&manifest, &signature, &keys).is_ok());
    signature.push(b'\n');
    assert_eq!(
        verify_manifest(&manifest, &signature, &keys),
        Err(Refusal::OversizedSignature)
    );
}

#[test]
fn key_files_hold_only_ed25519_keys_with_different_ids() {
    let (a, b) = (TestKey::generate(), TestKey::generate());
    let (a_pub, b_pub) = (a.pub_file(), b.pub_file());
    let slh = &SLH_DSA.0;
    for (current, next) in [(slh.as_str(), ""), (slh, &a_pub), (&a_pub, slh)] {
        let why = keys_from(current, next).unwrap_err();
        assert!(why.contains("SLH-DSA"), "{why}");
    }
    let twin = with_header(&b_pub, &header_of(&a_pub));
    let why = keys_from(&a_pub, &format!("# notes\n{twin}")).unwrap_err();
    assert!(why.contains("same key id"), "{why}");
    assert_eq!(keys_from(&a_pub, &b_pub).unwrap().len(), 2);
}

#[test]
fn without_keys_nothing_verifies() {
    let key = TestKey::generate();
    let manifest = manifest_for(BINARY, "1.2.3");
    assert!(matches!(
        verify_manifest(&manifest, &key.sign(&manifest), &[]),
        Err(Refusal::NoKeys(_))
    ));
}

/// A manifest signed by a trusted key but with bad content is still refused.
fn refusal_for_signed(manifest: &str) -> Refusal {
    let key = TestKey::generate();
    verify_manifest(
        manifest.as_bytes(),
        &key.sign(manifest.as_bytes()),
        &[key.release_key(KeyRole::Current)],
    )
    .expect_err(manifest)
}

#[test]
fn signed_manifests_with_bad_content_are_refused() {
    let sha = "a".repeat(64);
    let good = |field: &str, value: &str| {
        let mut fields = vec![
            ("format", format!("\"{MANIFEST_FORMAT}\"")),
            ("version", "\"1.2.3\"".to_owned()),
            ("target", format!("\"{TARGET}\"")),
            ("sha256", format!("\"{sha}\"")),
            ("size", "1000".to_owned()),
        ];
        for (name, v) in &mut fields {
            if *name == field {
                *v = value.to_owned();
            }
        }
        let body: Vec<String> = fields
            .into_iter()
            .filter(|(_, v)| !v.is_empty())
            .map(|(k, v)| format!("\"{k}\":{v}"))
            .collect();
        format!("{{{}}}", body.join(","))
    };
    // The template itself is fine.
    let key = TestKey::generate();
    let manifest = good("", "");
    verify_manifest(
        manifest.as_bytes(),
        &key.sign(manifest.as_bytes()),
        &[key.release_key(KeyRole::Current)],
    )
    .expect("template verifies");

    let malformed = [
        good("format", "\"fleet-agent-release-manifest/2\""),
        good("format", ""),
        good("version", "\"1.2\""),
        good("version", "\"v1.2.3\""),
        good("version", "\"01.2.3\""),
        good("version", "\"1.2.3+build.5\""),
        good("version", &format!("\"1.2.3-{}\"", "a".repeat(60))),
        good("version", "123"),
        good("sha256", &format!("\"{}\"", "A".repeat(64))),
        good("sha256", &format!("\"{}\"", "a".repeat(63))),
        good("sha256", &format!("\"{}g\"", "a".repeat(63))),
        good("size", "0"),
        good("size", &(MAX_BINARY_BYTES + 1).to_string()),
        good("size", "-1"),
        good("size", ""),
        format!("{},\"extra\":1}}", good("", "").trim_end_matches('}')),
        "[]".to_owned(),
        "not json".to_owned(),
    ];
    for manifest in &malformed {
        assert!(
            matches!(refusal_for_signed(manifest), Refusal::MalformedManifest(_)),
            "{manifest}"
        );
    }
    assert_eq!(
        refusal_for_signed(&good("target", "\"aarch64-unknown-linux-musl\"")),
        Refusal::WrongTarget("aarch64-unknown-linux-musl".into())
    );
}

#[test]
fn pre_release_versions_are_accepted_and_ordered_before_the_release() {
    let key = TestKey::generate();
    let manifest = manifest_for(BINARY, "1.3.0-rc.1");
    let verified = verify_manifest(
        &manifest,
        &key.sign(&manifest),
        &[key.release_key(KeyRole::Current)],
    )
    .unwrap();
    assert!(verified.manifest.version < semver::Version::new(1, 3, 0));
    assert!(verified.manifest.version > semver::Version::new(1, 2, 9));
}

#[test]
fn a_binary_of_the_wrong_size_or_content_is_refused() {
    let key = TestKey::generate();
    let manifest_bytes = manifest_for(BINARY, "1.2.3");
    let manifest = verify_manifest(
        &manifest_bytes,
        &key.sign(&manifest_bytes),
        &[key.release_key(KeyRole::Current)],
    )
    .unwrap()
    .manifest;
    let mut longer = BINARY.to_vec();
    longer.push(0);
    assert_eq!(
        check_binary(&manifest, &longer[..]).unwrap(),
        Err(Refusal::SizeMismatch {
            expected: BINARY.len() as u64,
            actual: BINARY.len() as u64 + 1
        })
    );
    assert_eq!(
        check_binary(&manifest, &BINARY[1..]).unwrap(),
        Err(Refusal::SizeMismatch {
            expected: BINARY.len() as u64,
            actual: BINARY.len() as u64 - 1
        })
    );
    let mut flipped = BINARY.to_vec();
    flipped[10] ^= 1;
    assert_eq!(
        check_binary(&manifest, &flipped[..]).unwrap(),
        Err(Refusal::ChecksumMismatch)
    );
}

#[test]
fn an_endless_binary_is_read_only_to_one_byte_past_the_size() {
    let manifest = Manifest {
        version: semver::Version::new(1, 0, 0),
        target: TARGET.into(),
        sha256: [0; 32],
        size: 10,
    };
    let result = check_binary(&manifest, io::repeat(0)).unwrap();
    assert_eq!(
        result,
        Err(Refusal::SizeMismatch {
            expected: 10,
            actual: 11
        })
    );
}

#[test]
fn the_embedded_key_files_parse() {
    // Fails the build's tests if a key file is edited into something the agent cannot read.
    let keys = embedded_keys().expect("release-keys/*.pub parse");
    assert!(keys.len() <= 2);
    if let Some(first) = keys.first() {
        assert_eq!(first.role, KeyRole::Current);
    }
}

#[test]
fn key_files_are_strict() {
    let (a, b) = (TestKey::generate(), TestKey::generate());
    let (a_pub, b_pub) = (a.pub_file(), b.pub_file());
    let none = "# no key yet\n\n# still none\n";
    assert_eq!(keys_from(none, none).unwrap().len(), 0);
    let keys = keys_from(&format!("# notes\n{a_pub}"), none).unwrap();
    assert_eq!(keys.len(), 1);
    assert_eq!(keys[0].role, KeyRole::Current);
    let keys = keys_from(&a_pub, &b_pub).unwrap();
    assert_eq!(
        keys.iter().map(|k| k.role).collect::<Vec<_>>(),
        [KeyRole::Current, KeyRole::Next]
    );

    assert!(keys_from(none, &b_pub).is_err(), "next without current");
    assert!(keys_from(&a_pub, &a_pub).is_err(), "the same key twice");
    let key_line = a_pub.lines().nth(1).unwrap().to_owned();
    for bad in [
        key_line.clone(),
        format!("{a_pub}{b_pub}"),
        format!(
            "untrusted comment: x\n{}\n",
            &key_line[..key_line.len() - 4]
        ),
        "untrusted comment: x\nnot base64\n".to_owned(),
        // A secret key file is not a public key.
        a.pair
            .sk
            .to_box(None)
            .expect("secret key box")
            .into_string(),
    ] {
        assert!(keys_from(&bad, none).is_err(), "{bad}");
    }
}

#[test]
fn sha256_parsing_is_strict() {
    assert_eq!(parse_sha256(&"0".repeat(64)), Some([0; 32]));
    let digest = ring::digest::digest(&ring::digest::SHA256, b"abc");
    assert_eq!(
        parse_sha256(&hex(digest.as_ref())).unwrap(),
        digest.as_ref()
    );
    assert_eq!(parse_sha256(&"0".repeat(62)), None);
    assert_eq!(parse_sha256(&format!("{}é", "0".repeat(62))), None);
    assert_eq!(parse_sha256(&"F".repeat(64)), None);
}

#[test]
fn verify_release_arguments_parse() {
    let args = |list: &[&str]| list.iter().map(OsString::from).collect::<Vec<_>>();
    assert_eq!(
        parse_args(args(&[
            "--manifest",
            "m.json",
            "--signature=m.json.minisig",
            "--binary",
            "bin"
        ])),
        Ok(Command::Verify {
            manifest: "m.json".into(),
            signature: "m.json.minisig".into(),
            binary: "bin".into(),
        })
    );
    assert_eq!(parse_args(args(&["--help"])), Ok(Command::Help));
    for bad in [
        &["--manifest", "m"][..],
        &["--manifest", "m", "--signature", "s"],
        &[
            "--manifest",
            "m",
            "--manifest",
            "m",
            "--signature",
            "s",
            "--binary",
            "b",
        ],
        &["--manifest=", "--signature", "s", "--binary", "b"],
        &[
            "--manifest",
            "m",
            "--signature",
            "s",
            "--binary",
            "b",
            "extra",
        ],
        &["--bogus"],
        &["--binary"],
    ] {
        assert!(parse_args(args(bad)).is_err(), "{bad:?}");
    }
}

#[test]
fn verify_files_checks_everything_on_disk() {
    let dir = crate::test_support::TempDir::new();
    let key = TestKey::generate();
    let keys = [key.release_key(KeyRole::Current)];
    let manifest = manifest_for(BINARY, "1.2.3");
    std::fs::write(dir.path("m.json"), &manifest).unwrap();
    std::fs::write(dir.path("m.json.minisig"), key.sign(&manifest)).unwrap();
    std::fs::write(dir.path("bin"), BINARY).unwrap();
    std::fs::write(dir.path("other"), b"another binary").unwrap();
    std::fs::create_dir(dir.path("dir")).unwrap();
    let run = |m: &str, s: &str, b: &str| {
        verify_files_with(&keys, &dir.path(m), &dir.path(s), &dir.path(b))
    };

    let verified = run("m.json", "m.json.minisig", "bin")
        .ok()
        .expect("verifies");
    assert_eq!(verified.manifest.version.to_string(), "1.2.3");
    assert!(matches!(
        run("m.json", "m.json.minisig", "other"),
        Err(Failure::Refused(Refusal::SizeMismatch { .. }))
    ));
    for (m, s, b) in [
        ("missing", "m.json.minisig", "bin"),
        ("m.json", "missing", "bin"),
        ("m.json", "m.json.minisig", "missing"),
        ("m.json", "m.json.minisig", "dir"),
        ("dir", "m.json.minisig", "bin"),
    ] {
        assert!(
            matches!(run(m, s, b), Err(Failure::Unreadable(_))),
            "{m} {s} {b}"
        );
    }
    // A post-quantum signature is read far enough to be named (#450).
    std::fs::write(dir.path("slh.minisig"), &SLH_DSA.1).unwrap();
    assert!(matches!(
        run("m.json", "slh.minisig", "bin"),
        Err(Failure::Refused(Refusal::UnsupportedAlgorithm(_)))
    ));
    // An oversized manifest is not read.
    std::fs::write(dir.path("big.json"), vec![b' '; 8192]).unwrap();
    assert!(matches!(
        run("big.json", "m.json.minisig", "bin"),
        Err(Failure::Unreadable(_))
    ));

    // This test binary embeds whatever release-keys/ holds, never this throwaway key.
    assert!(matches!(
        verify_files(
            &dir.path("m.json"),
            &dir.path("m.json.minisig"),
            &dir.path("bin")
        ),
        Err(Failure::Refused(Refusal::NoKeys(_) | Refusal::UnknownKey))
    ));
}

/// Runs `scripts/release-manifest.sh`, which the release workflow uses to write the manifest.
fn manifest_script(version: &str, target: &str, binary: &Path) -> std::process::Output {
    std::process::Command::new("sh")
        .arg(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/scripts/release-manifest.sh"
        ))
        .args([version, target])
        .arg(binary)
        .output()
        .expect("run scripts/release-manifest.sh")
}

#[test]
fn the_release_workflow_script_writes_a_manifest_the_agent_accepts() {
    let dir = crate::test_support::TempDir::new();
    std::fs::write(dir.path("bin"), BINARY).unwrap();
    let output = manifest_script("1.4.0-rc.2", TARGET, &dir.path("bin"));
    assert!(output.status.success(), "{output:?}");
    let manifest = parse_manifest(&output.stdout).expect("the script's manifest parses");
    assert_eq!(manifest.version.to_string(), "1.4.0-rc.2");
    assert_eq!(check_binary(&manifest, BINARY).unwrap(), Ok(()));
    // Exactly the format the tests sign, so the bytes the agent verifies are the bytes published.
    assert_eq!(output.stdout, manifest_for(BINARY, "1.4.0-rc.2"));

    std::fs::write(dir.path("empty"), b"").unwrap();
    for (version, target, binary) in [
        ("1.2", TARGET, "bin"),
        ("v1.2.3", TARGET, "bin"),
        ("1.2.3+build", TARGET, "bin"),
        ("1.2.3\",\"size\":1,\"x\":\"", TARGET, "bin"),
        ("1.2.3", "x86_64\"", "bin"),
        ("1.2.3", TARGET, "missing"),
        ("1.2.3", TARGET, "empty"),
    ] {
        let output = manifest_script(version, target, &dir.path(binary));
        assert!(
            !output.status.success() && output.stdout.is_empty(),
            "{version} {target} {binary}: {output:?}"
        );
    }
}

#[test]
fn hostile_manifests_never_panic_and_only_a_well_formed_one_parses() {
    // parse_manifest only ever sees bytes whose signature verified, but it must not trust them either.
    let keys = ["format", "version", "target", "sha256", "size"];
    let check = |value: &serde_json::Value| -> bool {
        let bytes = serde_json::to_vec(value).unwrap();
        // The same bytes cut short, as a torn download would leave them.
        assert!(parse_manifest(&bytes[..bytes.len() / 2]).is_err());
        match parse_manifest(&bytes) {
            Ok(manifest) => {
                assert_eq!(value["format"], MANIFEST_FORMAT);
                assert_eq!(manifest.target, TARGET);
                assert!((1..=MAX_BINARY_BYTES).contains(&manifest.size));
                assert!(manifest.version.build.is_empty());
                assert_eq!(value["version"], manifest.version.to_string());
                assert_eq!(value["sha256"], hex(&manifest.sha256));
                true
            }
            Err(_) => false,
        }
    };
    crate::test_support::hostile::each(&keys, |value| {
        check(value);
    });
    // One field at a time of a valid manifest, so hostile values reach every check after `format`.
    let valid: serde_json::Value = serde_json::from_slice(&manifest_for(BINARY, "1.2.3")).unwrap();
    assert!(check(&valid), "the valid manifest parses");
    let (mut accepted, mut refused) = (0, 0);
    crate::test_support::hostile::each_mutation(&valid, &keys, |value| {
        if check(value) {
            accepted += 1;
        } else {
            refused += 1;
        }
    });
    assert!(
        refused > 0 && accepted > 0,
        "{accepted} accepted, {refused} refused"
    );
}
