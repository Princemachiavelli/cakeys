# pkcs11.nix

PKCS#11 for the Nix module system. It takes nixpkgs' `lib`, reads the OASIS PKCS#11 header, and it
knows nothing of cakeys. cakeys builds its keys.toml schema on it (`../keys-toml.nix`): the
profile selection, the tool tables and everything else that only cakeys reads are there, not
here. It is developed here and is meant to be published on its own.

```nix
pkcs11 = import ./nix/pkcs11 { inherit lib; };   # the header flake.lock pins

options.obj = pkcs11.mkObjectOption { };          # an object, checked when it is read
pkcs11.values.CKM_AES_GCM                         # 4183
pkcs11.nameOf "keyTypes" 3                        # "CKK_EC"
pkcs11.uri.build {
  token.label = "main";
  object = { label = "signing"; class = "CKO_PRIVATE_KEY"; };
}                                                 # "pkcs11:token=main;object=signing;type=private"
```

## Where the tables come from

- **Read from the header while Nix evaluates** (`header.nix`): every `#define CK?_*` of
  `pkcs11t.h`, with its numeric value, its alias target, and its `Deprecated` or `Historical`
  mark. By default the header is `published/3-02/pkcs11t.h` at the revision flake.lock pins for
  the input `pkcs11-oasis` (`oasis.nix`, a fixed-output fetch). The flake's `lib.pkcs11` passes
  the input itself, so an override of it applies; `header = <path>` reads another one.
- **Written from the specification by hand**, since the header does not say them: which classes
  each key type may be, its type parameters and its secret key lengths (`key-types.nix`), the
  boolean attributes of each class (`attributes.nix`), and the named curves (`curves.nix`). A
  length is constrained only where the specification fixes it without doubt.

## What it has

| Attribute | What it is |
|---|---|
| `names.{classes,keyTypes,attributes,mechanisms,certificateTypes,returnValues,userTypes,hwFeatureTypes,profiles}` | The header's names of each kind, in header order |
| `values.<CK*>`, `constants` | Every constant's numeric value, and all names in header order |
| `aliasOf`, `deprecated`, `historical` | What the header says of a name: the name it is defined as, and its marks |
| `nameOf kind value` | A value's name: the current one where several share it (`CKK_EC`, not `CKK_ECDSA`) |
| `shortName name` | A formal name as one lowercase word, for a tool's own spelling: `CKK_GENERIC_SECRET` is `generic_secret`, `CKA_SIGN` is `sign`. Unambiguous within one kind only |
| `fromShortName kind short` | The formal name of a short one among a kind's names (`fromShortName "keyTypes" "generic_secret"` is `CKK_GENERIC_SECRET`) |
| `arrayAttributes` | The attributes with `CKF_ARRAY_ATTRIBUTE` (templates, `CKA_ALLOWED_MECHANISMS`) |
| `parameterSets.{mlDsa,mlKem,slhDsa}` | The `CKP_*` parameter sets of each family |
| `keyTypes.<CKK>` | Every key type: the classes it may be and its type parameters, or `aliasOf` |
| `curves.<name>` | The named curves: family, display name, other accepted names, OID |
| `booleanAttributes.<CKO>` | The boolean attributes of each class |
| `types.{object,token,objectClass,keyType,certificateType,hex,attributes,valueInFile,locator,fileLocator}` | Option types; `token` holds its `objects`, `fileLocator` allows `{ file = ...; }` |
| `objectOptions { ... }`, `objectOnTokenOptions { ... }`, `locatorOptions { ... }`, `tokenOptions { ... }` | Option sets of those types, for a layer to narrow and extend |
| `mkObjectOption`, `mkTokenOption` | Options of `types.object` and `types.token` that throw, listing every error, when read |
| `checkObject`, `checkToken`, `checkAttributes`, `checkLocator` | What the option types cannot check alone |
| `uri.build { library ?, slot ?, token ?, object ?, query ? }` | An RFC 7512 URI as a string, from values known while Nix evaluates |
| `uri.buildFile runCommand { ..., object.idFile }` | The same URI as a file a build writes, for an id only a build knows (no IFD) |
| `uriOf { token, object, modulePath ?, pinSource ? }` | The URI of an object of `types.object` on a token of `types.token` |
| `uri.escapePath`, `uri.escapeQuery`, `uri.escapeId`, `uri.unescape`, `uri.attribute` | The URI's encoding, and reading an attribute back |
| `render` | An evaluated option tree as plain data: nulls and `_module` removed |
| `canonicalKeyType`, `canonicalCurve` | `CKK_ECDSA` to `CKK_EC`; `P-256`, `prime256v1` or the OID to `secp256r1` |

A curve the table does not name is written as its dotted OID; its family is then unchecked.

## URIs

`uri.build` makes a URI while Nix evaluates, from values the configuration holds. A value may
be a store path (a module path): the string then depends on it, and nothing is built to
evaluate it. An id that only a build knows (a file a derivation writes) goes through
`uri.buildFile`: everything else is escaped while Nix evaluates, the build reads the id file
and splices its escape in, and the URI is the file it writes. Read that file in a build or at
run time, never with `builtins.readFile`, which would build it to evaluate.

A path attribute keeps the unreserved characters and escapes every other byte, `/` included.
`id` escapes every byte. A query attribute also keeps `/` and `:`. The attributes come in one
fixed order. Text is escaped byte by byte as UTF-8. The string says where an object should be,
not that the object there is the right one: a consumer that must know that gets the string
through a check of the object, as cakeys does.

## Tests

The cakeys repository's `checks.keys-toml` (`../tests/keys-toml/default.nix`) checks the
following:

- the header's names equal crates/p11-names' names, and its values are right;
- every key type is described, and an example object of each passes `checkObject`;
- each kind of inconsistency is caught;
- URIs come out as cakeys' Rust encoder writes them, byte for byte: every URI that a lock in
  that repository records, and the vectors the encoder writes
  (`crates/pkcs11/tests/data/uri-vectors.json`, `UPDATE_EXPECT=1` after an encoder change),
  which hold every byte a Nix string can;
- properties over random inputs from a seed (`properties.nix`): escapes, ids and URIs; objects
  of every key type and class the specification allows, and single faults of each rule; a
  failure names its seed and cases. `checks.keys-toml.withSeed "<seed>"` runs another seed;
- `cakeys validate` takes every random keys.toml the schema takes and refuses each single
  fault the schema refuses.

`cargo xtask nix-mutants` (`nix run .#nix-mutants`) mutates this library and the keys.toml
schema, and runs the eval-time tests against each mutant; the survivors that may stay, each
with why, are in `../nix-mutants-baseline.toml`.
