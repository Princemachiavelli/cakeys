//! get_attributes on an EC P-256 private key, through whatever module is named.
//!
//!   get-attributes-probe <module.so> <token label> <user pin>
//!
//! Generates the key pair (label "ec") if the token has none, then prints what
//! `Session::get_attributes` returns for a fixed list of attribute types, and which requested
//! types are missing from the result.

use cryptoki::context::{CInitializeArgs, CInitializeFlags, Pkcs11};
use cryptoki::mechanism::Mechanism;
use cryptoki::object::{Attribute, AttributeType, ObjectClass};
use cryptoki::session::UserType;
use cryptoki::types::AuthPin;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let (module, label, pin) = (&args[1], &args[2], &args[3]);
    let ctx = Pkcs11::new(module).expect("load module");
    ctx.initialize(CInitializeArgs::new(CInitializeFlags::OS_LOCKING_OK)).expect("C_Initialize");
    let slot = ctx
        .get_slots_with_token()
        .unwrap()
        .into_iter()
        .find(|s| ctx.get_token_info(*s).map(|t| t.label() == label).unwrap_or(false))
        .expect("token");
    let session = ctx.open_rw_session(slot).unwrap();
    session.login(UserType::User, Some(&AuthPin::new(pin.clone().into()))).unwrap();

    let find = [Attribute::Class(ObjectClass::PRIVATE_KEY), Attribute::Label(b"ec".to_vec())];
    let mut keys = session.find_objects(&find).unwrap();
    if keys.is_empty() {
        // P-256: OID 1.2.840.10045.3.1.7
        let p256 = vec![0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
        let public = [
            Attribute::Token(true),
            Attribute::Verify(true),
            Attribute::EcParams(p256),
            Attribute::Label(b"ec".to_vec()),
        ];
        let private =
            [Attribute::Token(true), Attribute::Private(true), Attribute::Sign(true), Attribute::Label(b"ec".to_vec())];
        session.generate_key_pair(&Mechanism::EccKeyPairGen, &public, &private).unwrap();
        keys = session.find_objects(&find).unwrap();
    }
    let key = keys[0];

    let wanted = [
        AttributeType::Class,
        AttributeType::KeyType,
        AttributeType::Sign,
        AttributeType::Modifiable,
        AttributeType::Copyable,
        AttributeType::Destroyable,
        AttributeType::KeyGenMechanism,
        AttributeType::WrapWithTrusted,
        AttributeType::Label,
    ];
    match session.get_attributes(key, &wanted) {
        Ok(attrs) => {
            for a in &attrs {
                println!("  {a:?}");
            }
            let got: Vec<AttributeType> = attrs.iter().map(|a| a.attribute_type()).collect();
            let missing: Vec<_> = wanted.iter().filter(|t| !got.contains(t)).collect();
            println!("  missing (reported unavailable): {missing:?}");
        }
        Err(e) => println!("  get_attributes error: {e}"),
    }
}
