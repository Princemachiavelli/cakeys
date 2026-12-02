use cakeys_core::config::ModuleInfo;
use cakeys_pkcs11::Provider;
use cakeys_pkcs11::provider::{Registration, inventory};

struct TestProvider;

impl Provider for TestProvider {
    fn name(&self) -> &'static str {
        "test-provider"
    }

    fn matches(&self, module: &ModuleInfo) -> bool {
        module.manufacturer == "Test HSM"
    }
}

inventory::submit! {
    Registration { build: || std::sync::Arc::new(TestProvider) }
}
