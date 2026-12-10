use std::env;
use std::error::Error;
use std::net::SocketAddr;

const DATABASE_URL: &str = "DATABASE_URL";
const ADDRESS: &str = "ROLEPARTY_ADDRESS";
const DEFAULT_ADDRESS: &str = "0.0.0.0:8080";

pub struct Configuration {
    pub database_url: String,
    pub address: SocketAddr,
}

impl Configuration {
    pub fn from_environment() -> Result<Self, Box<dyn Error>> {
        Self::from_variables(|name| env::var(name).ok())
    }

    fn from_variables(variable: impl Fn(&str) -> Option<String>) -> Result<Self, Box<dyn Error>> {
        let database_url = variable(DATABASE_URL).ok_or(format!("{DATABASE_URL} is not set"))?;
        let address = variable(ADDRESS).unwrap_or_else(|| DEFAULT_ADDRESS.to_string());
        let address = address.parse().map_err(|error| format!("{ADDRESS} is not a valid address ({address}): {error}"))?;

        Ok(Self { database_url, address })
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

    #[test]
    fn reads_the_configuration() {
        let configuration = configuration(&[(DATABASE_URL, "postgres://localhost/roleparty"), (ADDRESS, "127.0.0.1:9000")]).unwrap();

        assert_eq!(configuration.database_url, "postgres://localhost/roleparty");
        assert_eq!(configuration.address, SocketAddr::from(([127, 0, 0, 1], 9000)));
    }

    #[test]
    fn listens_on_port_8080_by_default() {
        let configuration = configuration(&[(DATABASE_URL, "postgres://localhost/roleparty")]).unwrap();

        assert_eq!(configuration.address, SocketAddr::from(([0, 0, 0, 0], 8080)));
    }

    #[test]
    fn requires_the_database_url() {
        let error = configuration(&[]).err().unwrap();

        assert_eq!(error.to_string(), "DATABASE_URL is not set");
    }

    #[test]
    fn rejects_an_invalid_address() {
        let error = configuration(&[(DATABASE_URL, "postgres://localhost/roleparty"), (ADDRESS, "localhost")]).err().unwrap();

        assert!(error.to_string().starts_with("ROLEPARTY_ADDRESS is not a valid address (localhost)"));
    }
}
