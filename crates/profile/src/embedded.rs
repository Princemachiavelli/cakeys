//! The profile files that this build ships (docs/CAPROBE.md D11). They are committed under
//! profiles/ and embedded in the binary, so the binary can answer queries without the source
//! checkout. They are listed explicitly. To add a new profile, add its file and an entry here,
//! and nothing else.

/// The embedded baseline, the only one that a set uses: (path for messages, content).
pub(crate) const BASELINE_FILE: (&str, &str) =
    ("profiles/baselines/pkcs11-3.2.toml", include_str!("../../../profiles/baselines/pkcs11-3.2.toml"));

/// The embedded profiles (layers, hardware, modules): (path for messages, content).
pub const PROFILE_FILES: &[(&str, &str)] = &[
    ("profiles/hardware/swtpm.toml", include_str!("../../../profiles/hardware/swtpm.toml")),
    ("profiles/layers/cryptoki.toml", include_str!("../../../profiles/layers/cryptoki.toml")),
    // Two releases of one forwarder, which reports the same C_GetInfo in both: the token's
    // mechanism list tells them apart (resolution.rs, release).
    ("profiles/layers/p11-kit.toml", include_str!("../../../profiles/layers/p11-kit.toml")),
    ("profiles/layers/p11-kit-0.26.6.toml", include_str!("../../../profiles/layers/p11-kit-0.26.6.toml")),
    (
        "profiles/modules/aws-cloudhsm/5.18+hsm2m-fips.toml",
        include_str!("../../../profiles/modules/aws-cloudhsm/5.18+hsm2m-fips.toml"),
    ),
    // This profile comes after the FIPS profile of the same module. PKCS#11 reports no FIPS
    // mode, so the two profiles match a module equally, and resolution then selects the first.
    (
        "profiles/modules/aws-cloudhsm/5.18+hsm2m-non-fips.toml",
        include_str!("../../../profiles/modules/aws-cloudhsm/5.18+hsm2m-non-fips.toml"),
    ),
    // The FIPS build comes first, as for CloudHSM. The two builds report the same C_GetInfo, so
    // they match equally, and resolution selects the first.
    ("profiles/modules/kmsp11/1.9+hsm-fips.toml", include_str!("../../../profiles/modules/kmsp11/1.9+hsm-fips.toml")),
    ("profiles/modules/kmsp11/1.9+hsm.toml", include_str!("../../../profiles/modules/kmsp11/1.9+hsm.toml")),
    ("profiles/modules/kryoptic/1.5.5.toml", include_str!("../../../profiles/modules/kryoptic/1.5.5.toml")),
    // kryoptic 1.5.4, nixpkgs' release, re-probed on demand (its provenance record): it hides its
    // version as 1.5.5 does, and only the token's model ("v1", where 1.5.5 says "1.5.5") tells
    // them apart. 1.5.5 comes first, so with no token to tell, it is used, with the measured rows
    // that both answer alike (resolution.rs, release_unknown).
    ("profiles/modules/kryoptic/1.5.4.toml", include_str!("../../../profiles/modules/kryoptic/1.5.4.toml")),
    ("profiles/modules/optee-pkcs11/4.7.toml", include_str!("../../../profiles/modules/optee-pkcs11/4.7.toml")),
    ("profiles/modules/softhsm/2.7.toml", include_str!("../../../profiles/modules/softhsm/2.7.toml")),
    (
        "profiles/modules/tpm2-pkcs11/1.10+amd-ftpm.toml",
        include_str!("../../../profiles/modules/tpm2-pkcs11/1.10+amd-ftpm.toml"),
    ),
    (
        "profiles/modules/tpm2-pkcs11/1.10+swtpm.toml",
        include_str!("../../../profiles/modules/tpm2-pkcs11/1.10+swtpm.toml"),
    ),
    ("profiles/modules/ykcs11/2.7.toml", include_str!("../../../profiles/modules/ykcs11/2.7.toml")),
];
