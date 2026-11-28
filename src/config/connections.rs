use std::collections::HashMap;

use serde::Deserialize;

/// One entry in `config/connections.json`. Only `driver` is fixed — it
/// selects which compiled-in `SqlDriver` implementation to use — the rest
/// of a connection's shape (host/port/database/user/passwordEnv today,
/// something else for a future driver) is driver-specific, so it's kept as
/// a flattened bag rather than a fixed struct.
#[derive(Clone, Deserialize)]
pub struct ConnectionConfig {
    pub driver: String,
    #[serde(flatten)]
    pub settings: HashMap<String, serde_json::Value>,
}

/// Prints the driver and the setting *names* only: the bag can hold a literal `password` (a mistake, but one that
/// must not reach a log through `{:?}`), so no value is ever shown.
impl std::fmt::Debug for ConnectionConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut keys: Vec<&str> = self.settings.keys().map(String::as_str).collect();
        keys.sort_unstable();
        f.debug_struct("ConnectionConfig").field("driver", &self.driver).field("setting_keys", &keys).finish()
    }
}
