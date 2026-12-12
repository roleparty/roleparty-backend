use std::env;
use std::error::Error;
use std::net::SocketAddr;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;

const DATABASE_URL: &str = "DATABASE_URL";
const ADDRESS: &str = "ROLEPARTY_ADDRESS";
const DEFAULT_ADDRESS: &str = "0.0.0.0:8080";
const CODE_KEY: &str = "ROLEPARTY_CODE_KEY";

pub struct Configuration {
    pub database_url: String,
    pub address: SocketAddr,
    pub code_key: [u8; 32],
}

impl Configuration {
    pub fn from_environment() -> Result<Self, Box<dyn Error>> {
        Self::from_variables(|name| env::var(name).ok())
    }

    fn from_variables(variable: impl Fn(&str) -> Option<String>) -> Result<Self, Box<dyn Error>> {
        let database_url = variable(DATABASE_URL).ok_or(format!("{DATABASE_URL} is not set"))?;
        let address = variable(ADDRESS).unwrap_or_else(|| DEFAULT_ADDRESS.to_string());
        let address = address.parse().map_err(|error| format!("{ADDRESS} is not a valid address ({address}): {error}"))?;
        let code_key = variable(CODE_KEY).ok_or(format!("{CODE_KEY} is not set"))?;
        let code_key = STANDARD.decode(code_key.trim()).ok().and_then(|bytes| bytes.try_into().ok());
        let code_key = code_key.ok_or(format!("{CODE_KEY} must be 32 bytes in base64"))?;

        Ok(Self { database_url, address, code_key })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::collections::HashMap;

    fn configuration(variables: &[(&str, &str)]) -> Result<Configuration, Box<dyn Error>> {
        let variables: HashMap<String, String> = variables.iter().map(|(name, value)| (name.to_string(), value.to_string())).collect();
        Configuration::from_variables(|name| variables.get(name).cloned())
    }

    const DATABASE: (&str, &str) = (DATABASE_URL, "postgres://localhost/roleparty");
    const KEY: (&str, &str) = (CODE_KEY, "BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc=");

    #[test]
    fn reads_the_configuration() {
        let configuration = configuration(&[DATABASE, (ADDRESS, "127.0.0.1:9000"), KEY]).unwrap();

        assert_eq!(configuration.database_url, "postgres://localhost/roleparty");
        assert_eq!(configuration.address, SocketAddr::from(([127, 0, 0, 1], 9000)));
        assert_eq!(configuration.code_key, [7; 32]);
    }

    #[test]
    fn listens_on_port_8080_by_default() {
        let configuration = configuration(&[DATABASE, KEY]).unwrap();

        assert_eq!(configuration.address, SocketAddr::from(([0, 0, 0, 0], 8080)));
    }

    #[test]
    fn requires_the_database_url() {
        let error = configuration(&[]).err().unwrap();

        assert_eq!(error.to_string(), "DATABASE_URL is not set");
    }

    #[test]
    fn rejects_an_invalid_address() {
        let error = configuration(&[DATABASE, (ADDRESS, "localhost"), KEY]).err().unwrap();

        assert!(error.to_string().starts_with("ROLEPARTY_ADDRESS is not a valid address (localhost)"));
    }

    #[test]
    fn requires_the_code_key() {
        let error = configuration(&[DATABASE]).err().unwrap();

        assert_eq!(error.to_string(), "ROLEPARTY_CODE_KEY is not set");
    }

    #[test]
    fn rejects_a_code_key_of_the_wrong_size() {
        for key in ["BwcHBwcHBwcHBwcH", "not base64!"] {
            let error = configuration(&[DATABASE, (CODE_KEY, key)]).err().unwrap();

            assert_eq!(error.to_string(), "ROLEPARTY_CODE_KEY must be 32 bytes in base64", "{key}");
        }
    }
}
