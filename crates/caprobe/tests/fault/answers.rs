//! The answers of single probes: each run below makes the module answer one probe otherwise
//! than `SoftHSM` or kryoptic does, and the row that the probe writes must say what the module
//! answered.

use super::*;

/// Runs `caprobe probe --token ref --write-probes` under `plan`, as [`probed`] does, with `env`
/// added to the run's environment.
fn probed_env(
    w: &Workdir,
    name: &str,
    plan: &str,
    env: &[(&str, &std::path::Path)],
) -> (i32, String, String, Vec<usize>) {
    let (path, trace) = (w.dir.join(format!("{name}.toml")), w.dir.join(format!("{name}.jsonl")));
    std::fs::write(&path, plan).unwrap();
    let _ = std::fs::remove_file(&trace);
    let args = ["probe", "--token", "ref", "--write-probes", "--rsa-max-bits", "2048"];
    let o = w.run_env(
        &args,
        &[&[("P11_FAULT_PLAN", path.as_path()), ("P11_FAULT_TRACE", trace.as_path())][..], env].concat(),
    );
    let mut fired = vec![0; rules(plan).len()];
    for call in calls(w, name) {
        if let Some(rule) = call["rule"].as_u64() {
            fired[usize::try_from(rule).unwrap() - 1] += 1;
        }
    }
    (code(&o), stdout(&o), stderr(&o), fired)
}

/// Returns the calls that the shim recorded in the trace of the run `name`.
fn calls(w: &Workdir, name: &str) -> Vec<serde_json::Value> {
    let trace = std::fs::read_to_string(w.dir.join(format!("{name}.jsonl"))).unwrap_or_default();
    trace.lines().map(|l| serde_json::from_str(l).unwrap()).collect()
}

/// Returns the number (the trace's `n`) of the call of `function` that returns the output of the
/// operation that the call `init` began: the last of the calls of `function` right after it (the
/// first may only ask for the output's length).
fn output_call(calls: &[serde_json::Value], init: &serde_json::Value, function: &str) -> u64 {
    let after = calls.iter().skip_while(|c| c["seq"] != init["seq"]).skip(1);
    let last = after.take_while(|c| c["fn"] == function).last();
    last.unwrap_or_else(|| panic!("no {function} after {init}"))["n"].as_u64().unwrap()
}

/// One run of [`answers`]: its name, the plan, the texts that the profile must hold, the texts
/// that it must not hold, and a text that the notes must hold.
type Answer<'a> = (&'a str, String, &'a [&'a str], &'a [&'a str], &'a str);

/// Probes under each run's plan, through `env`, and checks what the profile and the notes hold.
/// Every rule of the plan fires, the profile loads, and the decoy pairs that no probe made are
/// untouched.
fn answers(w: &Workdir, env: &[(&str, &std::path::Path)], runs: &[Answer]) {
    for (name, plan, present, absent, notes) in runs {
        let (exit, profile, said, fired) = probed_env(w, name, plan, env);
        assert_eq!(exit, 0, "{name}: {said}");
        assert_fired(name, plan, &fired, &said);
        let loaded = cakeys_profile::Profile::from_toml(&profile).unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_eq!(loaded.untested_problems(), Vec::<String>::new(), "{name}");
        for text in *present {
            assert!(profile.contains(text), "{name}: expected {text:?} in\n{profile}");
        }
        for text in *absent {
            assert!(!profile.contains(text), "{name}: {text:?} in\n{profile}");
        }
        assert!(said.contains(notes), "{name}: expected {notes:?} in {said}");
    }
}

/// Returns the numbers of two `CKM_AES_CTR` (0x1086) calls of the mode probe in the run `clean`:
/// the round trip's `C_Decrypt` on the generated key, and the host's check on the imported key,
/// whose `C_Encrypt` and `C_Decrypt` are the last CTR calls.
fn ctr_calls(clean: &[serde_json::Value]) -> (u64, (u64, u64)) {
    let inits = |f: &str| -> Vec<&serde_json::Value> {
        clean.iter().filter(|c| c["fn"] == f && c["mechanism"] == 0x1086).collect()
    };
    let (decrypts, encrypts) = (inits("C_DecryptInit"), inits("C_EncryptInit"));
    let host_encrypt = output_call(clean, encrypts[encrypts.len() - 1], "C_Encrypt");
    let host_decrypt = output_call(clean, decrypts[decrypts.len() - 1], "C_Decrypt");
    (output_call(clean, decrypts[decrypts.len() - 2], "C_Decrypt"), (host_encrypt, host_decrypt))
}

/// The host checks each mode on a key that it imported: a module that encrypts it otherwise than
/// the host, or that does not decrypt the host's ciphertext, is the host's no.
#[test]
fn the_mode_rows_are_checked_on_the_host() {
    let Some(w) = scratch("fault-probe-modes-host") else { return };
    let (exit, _, said, _) = probed_env(&w, "clean", "", &[]);
    assert_eq!(exit, 0, "{said}");
    let (_, (host_encrypt, host_decrypt)) = ctr_calls(&calls(&w, "clean"));
    let ctr = "\"crypt.CKM_AES_CTR.CKK_AES.32\" = { answer = \"yes\", by = \"host\" }";
    answers(
        &w,
        &[],
        &[
            (
                "CTR encrypts the imported key otherwise than the host",
                rule(&format!("fn = \"C_Encrypt\"\ncall = {host_encrypt}\ncorrupt = true")),
                &[
                    "\"crypt.CKM_AES_CTR.CKK_AES.32\" = { answer = \"no\", by = \"host\", evidence = \"a key imported from the host does not encrypt as the host does\" }",
                ],
                &[ctr],
                "",
            ),
            (
                "CTR decrypts the host's ciphertext to another plaintext",
                rule(&format!("fn = \"C_Decrypt\"\ncall = {host_decrypt}\ncorrupt = true")),
                &[
                    "\"crypt.CKM_AES_CTR.CKK_AES.32\" = { answer = \"no\", by = \"host\", evidence = \"a key imported from the host does not decrypt what the host encrypted\" }",
                ],
                &[ctr],
                "",
            ),
        ],
    );
}

/// The symmetric mode rows are the module's answers. A mode that the module refuses is the
/// module's no with its `CKR_*` value. A refused counter form of CTR moves on to the next form,
/// and the yes then names the form that worked. A round trip that gives another plaintext back
/// is the host's no (`the_mode_rows_are_checked_on_the_host` covers the host's own check). A key
/// type for which the module lists no mode gets no key for the mode probes (`SoftHSM` lists no `CKM_DES3_CBC`). An AES key wrap that the
/// module refuses as a mechanism is subtracted, and one whose unwrapped key has another check
/// value (`CKM_AES_ECB` of a zero block) than the wrapped key is noted.
#[test]
fn the_mode_and_key_wrap_rows_are_the_modules_answers() {
    let Some(w) = scratch("fault-probe-modes") else { return };
    let (exit, profile, said, _) = probed_env(&w, "clean", "", &[]);
    assert_eq!(exit, 0, "{said}");
    let ctr = "\"crypt.CKM_AES_CTR.CKK_AES.32\" = { answer = \"yes\", by = \"host\" }";
    let gcm = "\"crypt.CKM_AES_GCM.CKK_AES.32\" = { answer = \"yes\", by = \"host\" }";
    assert!(profile.contains(ctr) && profile.contains(gcm), "the honest module's rows: {profile}");
    let clean = calls(&w, "clean");
    // CKM_DES3_KEY_GEN (0x131).
    let (ctr_decrypt, _) = ctr_calls(&clean);
    let des3: Vec<&serde_json::Value> =
        clean.iter().filter(|c| c["fn"] == "C_GenerateKey" && c["mechanism"] == 0x131).collect();
    // The check value of the key that CKM_AES_KEY_WRAP (0x2109) unwrapped: the second encryption
    // after the unwrap (the first is the wrapped key's).
    let unwrap = clean.iter().find(|c| c["fn"] == "C_UnwrapKey" && c["mechanism"] == 0x2109).unwrap();
    let after = clean.iter().skip_while(|c| c["seq"] != unwrap["seq"]);
    let kcv = output_call(&clean, after.filter(|c| c["fn"] == "C_EncryptInit").nth(1).unwrap(), "C_Encrypt");
    let refuse = |mechanism: &str, rv: &str| {
        rule(&format!("fn = \"C_EncryptInit\"\nmechanism = \"{mechanism}\"\nrv = \"{rv}\""))
    };
    answers(
        &w,
        &[],
        &[
            (
                "GCM refused",
                refuse("CKM_AES_GCM", "CKR_MECHANISM_INVALID"),
                &[
                    "\"crypt.CKM_AES_GCM.CKK_AES.32\" = { answer = \"no\", by = \"module\", rv = \"CKR_MECHANISM_INVALID\"",
                ],
                &[gcm],
                "",
            ),
            (
                "CTR's first counter form refused",
                rule(
                    "fn = \"C_EncryptInit\"\nmechanism = \"CKM_AES_CTR\"\nnth = 1\nrv = \"CKR_MECHANISM_PARAM_INVALID\"",
                ),
                &[
                    ctr,
                    "\"crypt.CKM_AES_CTR.CKK_AES.32\" = \"refused the first parameters tried (CKR_MECHANISM_PARAM_INVALID); works with a 128-bit counter\"",
                ],
                &[],
                "",
            ),
            (
                "CTR's every counter form refused",
                refuse("CKM_AES_CTR", "CKR_MECHANISM_PARAM_INVALID"),
                &[
                    "\"crypt.CKM_AES_CTR.CKK_AES.32\" = { answer = \"no\", by = \"module\", rv = \"CKR_MECHANISM_PARAM_INVALID\"",
                ],
                &[ctr],
                "",
            ),
            (
                "CTR decrypts to another plaintext",
                rule(&format!("fn = \"C_Decrypt\"\ncall = {ctr_decrypt}\ncorrupt = true")),
                &[
                    "\"crypt.CKM_AES_CTR.CKK_AES.32\" = { answer = \"no\", by = \"host\", evidence = \"decrypting does not give the plaintext back\" }",
                ],
                &[ctr],
                "",
            ),
            (
                "AES key wrap refused as a mechanism",
                rule("fn = \"C_WrapKey\"\nmechanism = \"CKM_AES_KEY_WRAP\"\nrv = \"CKR_MECHANISM_INVALID\""),
                &["CKM_AES_KEY_WRAP = \"advertised but refused: C_WrapKey: CKR_MECHANISM_INVALID"],
                &[],
                "",
            ),
            (
                "AES key wrap unwraps to another key",
                rule(&format!("fn = \"C_Encrypt\"\ncall = {kcv}\ncorrupt = true")),
                &["CKM_AES_KEY_WRAP = \"wraps, but unwraps its own blob to another key\""],
                &[],
                "",
            ),
        ],
    );
    // The mode probes' key encrypts and decrypts (CKA_ENCRYPT, 0x104; CKA_DECRYPT, 0x105), and no
    // other probe generates a Triple DES key that does both.
    let both = [serde_json::json!(0x104), serde_json::json!(0x105)];
    let des3_modes: Vec<&serde_json::Value> = des3
        .iter()
        .filter(|c| both.iter().all(|a| c["attributes"].as_array().is_some_and(|t| t.contains(a))))
        .copied()
        .collect();
    assert_eq!(
        des3_modes,
        Vec::<&serde_json::Value>::new(),
        "a Triple DES key for the modes that SoftHSM does not list"
    );
}

/// `CKA_ALLOWED_MECHANISMS` that the module keeps but does not enforce is a yes `via =
/// "listed-only"`: the plan answers the clean run's refused CBC encryption with `CKR_OK` (the
/// `C_EncryptInit` and both of its `C_Encrypt` calls, the length and the output). And when the
/// count of the probe's objects before their cleanup finds nothing, no `delete` row is written,
/// and the run says so: the plan answers every search from that count on with nothing found.
#[test]
fn an_unenforced_list_and_an_empty_count_are_what_the_probe_saw() {
    let Some(w) = scratch("fault-probe-attrs") else { return };
    let (exit, _, said, _) = probed_env(&w, "clean", "", &[]);
    assert_eq!(exit, 0, "{said}");
    let clean = calls(&w, "clean");
    let inits: Vec<&serde_json::Value> = clean.iter().filter(|c| c["fn"] == "C_EncryptInit").collect();
    // CKM_AES_ECB (0x1081), and then a refused CKM_AES_CBC (0x1082).
    let cbc =
        inits.windows(2).find(|p| p[0]["mechanism"] == 0x1081 && p[1]["mechanism"] == 0x1082 && p[1]["rv"] != "CKR_OK");
    let cbc = cbc.unwrap_or_else(|| panic!("no ECB then refused CBC C_EncryptInit in the trace"))[1];
    let encrypts = clean.iter().filter(|c| c["fn"] == "C_Encrypt" && c["seq"].as_u64() < cbc["seq"].as_u64()).count();
    let listed_only = [
        rule(&format!("fn = \"C_EncryptInit\"\ncall = {}\nrv = \"CKR_OK\"", cbc["n"])),
        rule(&format!("fn = \"C_Encrypt\"\ncall = {}\nrv = \"CKR_OK\"", encrypts + 1)),
        rule(&format!("fn = \"C_Encrypt\"\ncall = {}\nrv = \"CKR_OK\"", encrypts + 2)),
    ]
    .concat();
    // The count before the cleanup: the searches by label between the last destruction of the
    // probes and the run of destructions of the cleanup.
    let cleanup = clean.len() - clean.iter().rev().position(|c| c["fn"] == "C_DestroyObject").unwrap() - 1;
    let start = clean[..cleanup].iter().rposition(|c| c["fn"] != "C_DestroyObject").unwrap();
    let searching = ["C_FindObjectsInit", "C_FindObjects", "C_FindObjectsFinal", "C_GetAttributeValue"];
    let count = clean[..=start].iter().rposition(|c| !searching.iter().any(|f| c["fn"] == *f)).unwrap();
    let first = clean[count..].iter().find(|c| c["fn"] == "C_FindObjects").unwrap();
    answers(
        &w,
        &[],
        &[
            (
                "CBC outside the list encrypts",
                listed_only,
                &[
                    "\"attr.set.CKA_ALLOWED_MECHANISMS.CKK_AES\" = { answer = \"yes\", by = \"host\", via = \"listed-only\" }",
                ],
                &[],
                "",
            ),
            (
                "the count finds nothing",
                rule(&format!("fn = \"C_FindObjects\"\nfrom = {}\nrv = \"CKR_OK\"", first["n"])),
                &[],
                &["\"delete."],
                "no delete rows: nothing found under the probe's labels to count",
            ),
        ],
    );
}

/// The ECDH and RSA decryption rows are the module's answers. The read-only derivation asks for
/// the template that derived in the read-write session. Without `CKM_SHA256_HMAC`, a sealed
/// secret is checked by its attributes: one that reports itself sealed decides no
/// `derive.ecdh.sealed` row, and one that reports itself extractable is the module's no. An
/// extractable secret that is not the shared secret is no derivation, and an OAEP decryption
/// to another plaintext is the host's no.
#[test]
fn the_derive_and_decrypt_rows_are_the_modules_answers() {
    let Some(w) = scratch("fault-probe-derive-paths") else { return };
    let (exit, _, said, _) = probed_env(&w, "clean", "", &[]);
    assert_eq!(exit, 0, "{said}");
    let clean = calls(&w, "clean");
    let derives: Vec<&serde_json::Value> = clean.iter().filter(|c| c["fn"] == "C_DeriveKey").collect();
    // The first key's proof derives first (DERIVES), then the sealed derivation, and then the
    // derivation in a read-only session of its own.
    let (sealed, read_only) =
        (derives[usize::try_from(DERIVES).unwrap()], derives[usize::try_from(DERIVES).unwrap() + 1]);
    let opened = clean.iter().any(|c| {
        c["fn"] == "C_OpenSession"
            && c["seq"].as_u64() > sealed["seq"].as_u64()
            && c["seq"].as_u64() < read_only["seq"].as_u64()
    });
    assert!(opened, "no session opened between {sealed} and {read_only}");
    // CKA_SIGN (0x108) is in the sealed template only.
    assert!(sealed["attributes"].as_array().unwrap().contains(&serde_json::json!(0x108)), "{sealed}");
    assert_eq!(read_only["attributes"], sealed["attributes"], "the read-only derivation's template");
    // The OAEP SHA-1 (0x220) decryption of the operation probes, which follows their PKCS#1 v1.5
    // decryption (CKM_RSA_PKCS, 1; CKM_RSA_PKCS_OAEP, 9).
    let inits: Vec<&serde_json::Value> = clean.iter().filter(|c| c["fn"] == "C_DecryptInit").collect();
    let oaep = inits.windows(2).find(|p| p[0]["mechanism"] == 1 && p[1]["mechanism"] == 9 && p[1]["hash"] == 0x220);
    let oaep =
        output_call(&clean, oaep.unwrap_or_else(|| panic!("no OAEP decryption after a PKCS#1 one"))[1], "C_Decrypt");
    let no_hmac = "[[rule]]\nfn = \"C_GetMechanismList\"\nhide_mechanisms = [\"CKM_SHA256_HMAC\"]\n".to_owned();
    let row = "\"derive.ecdh.sealed\" =";
    answers(
        &w,
        &[],
        &[
            (
                "an OAEP decryption to another plaintext",
                rule(&format!("fn = \"C_Decrypt\"\ncall = {oaep}\ncorrupt = true")),
                &[
                    "\"decrypt.rsa-oaep.SHA-1\" = { answer = \"no\", by = \"host\", evidence = \"decrypts to something else\" }",
                ],
                &[],
                "",
            ),
            (
                "no HMAC to check a sealed secret with",
                no_hmac.clone(),
                &["\"derive.ecdh.read-only\" = { answer = \"yes\""],
                &[row],
                "",
            ),
            (
                // The plan refuses every try of the sealed template, as in
                // `the_probe_records_what_a_misbehaving_module_does`, and the extractable try
                // derives from the decoy.
                "the extractable secret from another key",
                (DERIVES + 1..=DERIVES + 6)
                    .map(|n| rule(&format!("fn = \"C_DeriveKey\"\ncall = {n}\nrv = \"CKR_ATTRIBUTE_VALUE_INVALID\"")))
                    .chain([rule(&format!("fn = \"C_DeriveKey\"\ncall = {}\nuse_label = \"decoy\"", DERIVES + 7))])
                    .collect(),
                &["CKM_ECDH1_DERIVE = \"secp256r1: the derived secret is not the shared secret\""],
                &[row],
                "",
            ),
        ],
    );
    // The sealed secret's read of CKA_SENSITIVE and CKA_EXTRACTABLE (0x103, 0x162) in the run
    // without HMAC, which now reports the secret extractable.
    let unchecked = calls(&w, "no HMAC to check a sealed secret with");
    let sealed = unchecked.iter().filter(|c| c["fn"] == "C_DeriveKey").nth(usize::try_from(DERIVES).unwrap()).unwrap();
    let read = unchecked
        .iter()
        .skip_while(|c| c["seq"] != sealed["seq"])
        .find(|c| c["fn"] == "C_GetAttributeValue" && c["attributes"] == serde_json::json!([0x103, 0x162]))
        .unwrap();
    let extractable = rule(&format!(
        "fn = \"C_GetAttributeValue\"\ncall = {}\nattribute = \"CKA_EXTRACTABLE\"\nvalue = \"01\"",
        read["n"]
    ));
    answers(
        &w,
        &[],
        &[(
            "a sealed secret that reports itself extractable",
            no_hmac + &extractable,
            &[
                "\"derive.ecdh.sealed\" = { answer = \"no\", by = \"module\", evidence = \"derives only into a secret that is not sealed: it reports CKA_SENSITIVE = true, CKA_EXTRACTABLE = true\" }",
            ],
            &[],
            "",
        )],
    );
}

/// The generation rows of a module that does not list what it runs: a key-pair mechanism that
/// the module generates with is added, and a stand-in of the provider (AWS `CloudHSM`'s
/// `CKM_EC_KEY_PAIR_GEN` for Edwards keys) is noted whether or not it generates. A mechanism that
/// the module lists is run as itself, never through the provider's stand-in. And a run whose RSA
/// sizes stop below 2048 bits says that no RSA operation probe runs because of the sizes asked.
#[test]
fn unlisted_mechanisms_and_stand_ins_are_what_the_module_ran() {
    let Some(w) = scratch("fault-probe-unlisted") else { return };
    let hide = |m: &str| format!("[[rule]]\nfn = \"C_GetMechanismList\"\nhide_mechanisms = [\"{m}\"]\n");
    answers(
        &w,
        &[],
        &[(
            "EC generation not listed",
            hide("CKM_EC_KEY_PAIR_GEN"),
            &["CKM_EC_KEY_PAIR_GEN = \"not listed; generates\"", "\"generate.CKK_EC.secp256r1\" = { answer = \"yes\""],
            &[],
            "",
        )],
    );
    let o = w.run(&["probe", "--token", "ref", "--write-probes", "--rsa-max-bits", "1024"]);
    assert_eq!(code(&o), 0, "{}", stderr(&o));
    assert!(stderr(&o).contains("2048 bits or more, and --rsa-max-bits asks for none"), "{}", stderr(&o));
    let pin = w.dir.join("pin");
    w.write_config(&format!(
        "[tokens.ref]\nmodule = \"{}\"\ntokenLabel = \"kmtest\"\npinFile = \"{}\"\nprovider = \"aws-cloudhsm\"\nprobe = {{ scratch = true }}\n",
        fault_shim(),
        pin.display()
    ));
    let notes = |name: &str, plan: &str| {
        let (exit, profile, said, _) = probed_env(&w, name, plan, &[]);
        assert_eq!(exit, 0, "{name}: {said}");
        cakeys_profile::Profile::from_toml(&profile).unwrap_or_else(|e| panic!("{name}: {e}"))
    };
    let listed = notes("EdDSA listed", "");
    assert!(listed.capabilities.keys().any(|c| c.to_string() == "generate.CKK_EC_EDWARDS.edwards25519"));
    assert_eq!(listed.notes.get("CKM_EDDSA"), None, "a listed EdDSA run through the stand-in");
    assert!(!listed.untested.mechanisms.contains_key("CKM_EDDSA"), "{:?}", listed.untested.mechanisms);
    let stood_in = notes("Edwards generation not listed", &hide("CKM_EC_EDWARDS_KEY_PAIR_GEN"));
    assert_eq!(
        stood_in.notes.get("CKM_EC_EDWARDS_KEY_PAIR_GEN").map(String::as_str),
        Some("not listed; the provider's stand-in generates nothing")
    );
}

/// A purpose-bound module (the kmsp11 provider, on SoftHSM): the stale check destroys what an
/// interrupted run left under a binding's label and nothing else, and a bound AES key's modes
/// are probed with the mechanisms that its binding serves and the module lists. `SoftHSM` makes no
/// key from a binding's template, which names no length, so the plan answers each AES
/// generation `CKR_OK` without asking `SoftHSM`: the keys that the probe then uses are refused,
/// and the rows are those refusals.
#[test]
fn a_bound_modules_stale_keys_and_aes_modes_are_its_own() {
    let Some(w) = scratch("fault-probe-bound") else { return };
    let real = std::env::var("P11_FAULT_MODULE").unwrap();
    let stale =
        [Attribute::Token(true), Attribute::Label(b"caprobe-aes-256-gcm".to_vec()), Attribute::ValueLen(32.into())];
    open_session(&real, "kmtest", "1234").generate_key(&Mechanism::AesKeyGen, &stale).unwrap();
    let pin = w.dir.join("pin");
    w.write_config(&format!(
        "[tokens.ref]\nmodule = \"{}\"\ntokenLabel = \"kmtest\"\npinFile = \"{}\"\nprovider = \"kmsp11\"\nprobe = {{ scratch = true }}\n",
        fault_shim(),
        pin.display()
    ));
    let made = "[[rule]]\nfn = \"C_GenerateKey\"\nmechanism = \"CKM_AES_KEY_GEN\"\nrv = \"CKR_OK\"\n".to_owned();
    let refused = |m: &str| {
        format!("\"crypt.{m}.CKK_AES.32\" = {{ answer = \"no\", by = \"module\", rv = \"CKR_OBJECT_HANDLE_INVALID\"")
    };
    let (cbc, pad, ctr) = (refused("CKM_AES_CBC"), refused("CKM_AES_CBC_PAD"), refused("CKM_AES_CTR"));
    answers(
        &w,
        &[],
        &[
            (
                "bound AES keys",
                made.clone(),
                &[&cbc, &pad, &ctr],
                &[],
                "destroyed objects an interrupted probe left: caprobe-aes-256-gcm\n",
            ),
            (
                "bound AES keys, CTR not listed",
                made + "[[rule]]\nfn = \"C_GetMechanismList\"\nhide_mechanisms = [\"CKM_AES_CTR\"]\n",
                &[&cbc, &pad],
                &["\"crypt.CKM_AES_CTR."],
                "",
            ),
        ],
    );
    let s = open_session(&real, "kmtest", "1234");
    assert_eq!((s.labelled("caprobe-aes-256-gcm").len(), s.labelled("decoy").len()), (0, 2));
}

/// A scratch slot whose key the probe cannot read is refused even when it holds the probe's
/// mark: a key that is unread counts as a key that the probe did not leave, unless another key's
/// public key is read. The slot is the one that `a_slot_run_writes_its_mark_last` marks, with a
/// key pair added whose every attribute read fails.
#[test]
fn a_slot_with_an_unread_key_is_refused() {
    let name = "fault-probe-unread";
    let Some(real) = suite_var("P11_FAULT_MODULE", "CAKEYS_FAULT_REQUIRE", name) else { return };
    let w = Workdir::new(name);
    std::fs::write(w.dir.join("so-pin"), "5678\n").unwrap();
    w.write_config(&format!(
        "[tokens.ref]\nmodule = \"{}\"\ntokenLabel = \"kmtest\"\nprovider = \"ykcs11\"\npinFile = \"{}\"\n\
         soCredentialFile = \"{}\"\nprobe = {{ scratchId = \"05\" }}\n",
        fault_shim(),
        w.dir.join("pin").display(),
        w.dir.join("so-pin").display(),
    ));
    let (exit, _, said, _) = probed_env(&w, "mark", "", &[]);
    assert_eq!(exit, 0, "the run that marks the slot: {said}");
    let (exit, _, said, _) = probed_env(&w, "marked", "", &[]);
    assert_eq!(exit, 0, "the marked slot is refused: {said}");
    let label = Attribute::Label(b"unread".to_vec());
    let id = Attribute::Id(vec![0x05]);
    open_session(&real, "kmtest", "1234")
        .generate_key_pair(
            &Mechanism::EccKeyPairGen,
            &[Attribute::Token(true), label.clone(), id.clone(), Attribute::EcParams(P256.to_vec())],
            &[Attribute::Token(true), label, id, Attribute::Sign(true)],
        )
        .unwrap();
    let plan = rule("fn = \"C_GetAttributeValue\"\nof_label = \"unread\"\nrv = \"CKR_DEVICE_ERROR\"");
    let (exit, _, said, fired) = probed_env(&w, "unread", &plan, &[]);
    assert_fired("unread", &plan, &fired, &said);
    assert_eq!(exit, 17, "{said}");
    assert!(said.contains("holds objects caprobe did not leave there"), "{said}");
}

/// Returns a work directory whose token `ref` is kryoptic behind the shim, and kryoptic's module,
/// which the runs pass as `P11_FAULT_MODULE`.
fn kryoptic(name: &str) -> Option<(Workdir, String)> {
    let module = suite_var("CAKEYS_KRYOPTIC_MODULE", "CAKEYS_KRYOPTIC_REQUIRE", name)?;
    let w = Workdir::new(name);
    w.write_config(&reference_tokens(&fault_shim(), &w.dir));
    Some((w, module))
}

/// kryoptic's Montgomery and ML-KEM rows are its answers. A Montgomery generation that the module
/// does not list is added when it generates, and one that takes only the curve's name is a
/// `by-name` yes. Two sides that derive different secrets are the host's no, and so is a secret
/// with the host's ephemeral X25519 point that is not the host's. The shim offers only
/// the 2.40 functions, so `C_EncapsulateKey` cannot be called through it, which is no answer of
/// the module's and writes nothing. Directly, a refused encapsulation is the module's no, and the
/// derivations read their base keys.
#[test]
fn kryoptics_montgomery_and_kem_rows_are_its_answers() {
    let Some((w, module)) = kryoptic("fault-probe-kryoptic") else { return };
    let env: &[(&str, &std::path::Path)] = &[("P11_FAULT_MODULE", std::path::Path::new(&module))];
    let hidden =
        "[[rule]]\nfn = \"C_GetMechanismList\"\nhide_mechanisms = [\"CKM_EC_MONTGOMERY_KEY_PAIR_GEN\"]\n".to_owned();
    let kem = "\"encapsulate.CKK_ML_KEM.CKP_ML_KEM_512\" =";
    let ecdh = "\"derive.ecdh.CKK_EC_MONTGOMERY.curve25519\" = { answer = \"yes\", by = \"host\" }";
    answers(
        &w,
        env,
        &[(
            "Montgomery generation not listed",
            hidden.clone(),
            &["CKM_EC_MONTGOMERY_KEY_PAIR_GEN = \"not listed; generates\"", ecdh],
            &[kem],
            "no encapsulate.CKK_ML_KEM.CKP_ML_KEM_512 row: C_EncapsulateKey cannot be called",
        )],
    );
    let trace = calls(&w, "Montgomery generation not listed");
    // The derivations' base keys: secret keys (class 4) created with a value (CKA_VALUE, 0x11)
    // that derive (CKA_DERIVE, 0x10c). Only the AES one (CKK_AES, 0x1f) also encrypts
    // (CKA_ENCRYPT, 0x104), since an HKDF key refuses `CKA_ENCRYPT`.
    let has = |c: &serde_json::Value, a: u64| c["attributes"].as_array().is_some_and(|t| t.contains(&a.into()));
    let bases: Vec<(bool, bool)> = trace
        .iter()
        .filter(|c| {
            c["fn"] == "C_CreateObject" && c["class"] == serde_json::json!([4]) && has(c, 0x11) && has(c, 0x10c)
        })
        .map(|c| (c["key_type"] == serde_json::json!([0x1f]), has(c, 0x104)))
        .collect();
    assert!(bases.contains(&(true, true)) && bases.contains(&(false, false)), "{bases:?}");
    assert!(bases.iter().all(|(aes, encrypts)| aes == encrypts), "{bases:?}");
    // CKM_EC_MONTGOMERY_KEY_PAIR_GEN (0x1056): the first curve's pair, and the second pair of the
    // ECDH probe, whose two derivations follow it. Refused, the same two calls are the first
    // curve's tries by its OID, with and without usage, and its name is tried next.
    let gens: Vec<&serde_json::Value> =
        trace.iter().filter(|c| c["fn"] == "C_GenerateKeyPair" && c["mechanism"] == 0x1056).collect();
    let second = trace.iter().skip_while(|c| c["seq"] != gens[1]["seq"]);
    // After the two derivations on the token, the third derives with the host's ephemeral point.
    let derives: Vec<&serde_json::Value> = second.filter(|c| c["fn"] == "C_DeriveKey").collect();
    let value = output_call(&trace, derives[1], "C_GetAttributeValue");
    let host_value = output_call(&trace, derives[2], "C_GetAttributeValue");
    let refuse = |n: &serde_json::Value| {
        rule(&format!("fn = \"C_GenerateKeyPair\"\ncall = {n}\nrv = \"CKR_CURVE_NOT_SUPPORTED\""))
    };
    answers(
        &w,
        env,
        &[
            (
                "the two sides derive different secrets",
                hidden.clone()
                    + &rule(&format!(
                        "fn = \"C_GetAttributeValue\"\ncall = {value}\nattribute = \"CKA_VALUE\"\nvalue = \"{}\"",
                        "00".repeat(32)
                    )),
                &[
                    "\"derive.ecdh.CKK_EC_MONTGOMERY.curve25519\" = { answer = \"no\", by = \"host\", evidence = \"the two sides derive different secrets\" }",
                ],
                &[ecdh],
                "",
            ),
            (
                "the secret with the host's key is not the host's",
                hidden
                    + &rule(&format!(
                        "fn = \"C_GetAttributeValue\"\ncall = {host_value}\nattribute = \"CKA_VALUE\"\nvalue = \"{}\"",
                        "00".repeat(32)
                    )),
                &[
                    "\"derive.ecdh.CKK_EC_MONTGOMERY.curve25519\" = { answer = \"no\", by = \"host\", evidence = \"the module's secret with a host key is not the one that the host computes\" }",
                ],
                &[ecdh],
                "",
            ),
            (
                "curve25519 only by name",
                refuse(&gens[0]["n"]) + &refuse(&gens[1]["n"]),
                &["\"generate.CKK_EC_MONTGOMERY.curve25519\" = { answer = \"yes\", by = \"host\", via = \"by-name\" }"],
                &[],
                "",
            ),
        ],
    );
    let conf = std::fs::read_to_string(std::env::var("KRYOPTIC_CONF").unwrap()).unwrap();
    let denied = w.dir.join("kryoptic-no-ml-kem.conf");
    std::fs::write(&denied, (KRYOPTIC.hide_mechanisms)(&conf, &["CKM_ML_KEM"])).unwrap();
    w.write_config(&reference_tokens(&module, &w.dir));
    let o = w.run_env(
        &["probe", "--token", "ref", "--write-probes", "--rsa-max-bits", "2048"],
        &[("KRYOPTIC_CONF", &denied)],
    );
    assert_eq!(code(&o), 0, "{}", stderr(&o));
    let refused = "\"encapsulate.CKK_ML_KEM.CKP_ML_KEM_512\" = { answer = \"no\", by = \"module\", rv = \"CKR_MECHANISM_INVALID\"";
    assert!(stdout(&o).contains(refused), "{}", stdout(&o));
    assert!(stdout(&o).contains("\"derive.CKM_HKDF_DERIVE.CKK_GENERIC_SECRET\" = { answer = \"yes\", by = \"host\" }"));
    assert!(!stderr(&o).contains("no derive rows"), "{}", stderr(&o));
}

/// A module that expects a zeroed `pIv` and fills it with its own IV (p11-fault's `module_iv`
/// in front of kryoptic) refuses the GCM probes' patterned IV. Both the wrap/unwrap probe and the
/// encrypt/decrypt probe try again with zeros, decrypt/unwrap with the IV that the module wrote,
/// verify encrypt/decrypt against the host, and note that the IV is the module's.
#[test]
fn a_module_that_fills_a_zeroed_gcm_iv_is_noted_so() {
    let Some((w, module)) = kryoptic("fault-probe-module-iv") else { return };
    let env: &[(&str, &std::path::Path)] = &[("P11_FAULT_MODULE", std::path::Path::new(&module))];
    answers(
        &w,
        env,
        &[
            (
                "the module makes the GCM wrap IV",
                rule("fn = \"C_WrapKey\"\nmechanism = \"CKM_AES_GCM\"\nmodule_iv = true"),
                &[
                    "\"wrap.CKM_AES_GCM\" = \"round trip, the keys not compared (no CKM_AES_ECB check value); \
                     the module writes its own IV into a zeroed pIv (another: CKR_MECHANISM_PARAM_INVALID)\"",
                    "\"crypt.CKM_AES_GCM\" = \"the module takes the caller's IV\"",
                ],
                &[
                    "\"wrap.CKM_AES_GCM\" = \"round trip, the keys not compared (no CKM_AES_ECB check value); the module takes the caller's IV\"",
                ],
                "",
            ),
            (
                "the module makes the GCM encrypt IV",
                rule("fn = \"C_EncryptInit\"\nmechanism = \"CKM_AES_GCM\"\nmodule_iv = true"),
                &[
                    "\"crypt.CKM_AES_GCM.CKK_AES.32\" = { answer = \"yes\", by = \"host\" }",
                    "\"crypt.CKM_AES_GCM\" = \"the module writes its own IV into a zeroed pIv (another: CKR_MECHANISM_PARAM_INVALID)\"",
                    "\"wrap.CKM_AES_GCM\" = \"round trip, the keys not compared (no CKM_AES_ECB check value); the module takes the caller's IV\"",
                ],
                &["\"crypt.CKM_AES_GCM\" = \"the module takes the caller's IV\""],
                "",
            ),
        ],
    );
}
