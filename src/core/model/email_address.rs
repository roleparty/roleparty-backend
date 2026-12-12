use std::fmt::Display;
use std::fmt::Formatter;
use std::sync::LazyLock;

use structured_email_address::Config;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct EmailAddress(String);

static CONFIG: LazyLock<Config> = LazyLock::new(|| Config::builder().lowercase_all().build());

impl EmailAddress {
    pub fn parse(input: &str) -> Option<Self> {
        structured_email_address::EmailAddress::parse_with(input, &CONFIG).ok().map(|email_address| Self(email_address.canonical()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl Display for EmailAddress {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "{}", self.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parsed(input: &str) -> Option<String> {
        EmailAddress::parse(input).map(|email_address| email_address.to_string())
    }

    #[test]
    fn accepts_a_simple_address() {
        assert_eq!(parsed("gimli@roleparty.app"), Some("gimli@roleparty.app".to_string()));
    }

    #[test]
    fn lowercases_the_whole_address() {
        assert_eq!(parsed("Gimli@Roleparty.APP"), Some("gimli@roleparty.app".to_string()));
    }

    #[test]
    fn trims_the_spaces() {
        assert_eq!(parsed(" gimli@roleparty.app "), Some("gimli@roleparty.app".to_string()));
    }

    #[test]
    fn keeps_the_subaddress() {
        assert_eq!(parsed("gimli+dwarf@roleparty.app"), Some("gimli+dwarf@roleparty.app".to_string()));
    }

    #[test]
    fn encodes_an_accented_domain() {
        assert_eq!(parsed("gimli@rôleparty.fr"), Some("gimli@xn--rleparty-43a.fr".to_string()));
    }

    #[test]
    fn rejects_unreachable_addresses() {
        for input in ["gimli@localhost", "gimli@[192.168.1.1]", "gimli@roleparty"] {
            assert_eq!(parsed(input), None, "{input}");
        }
    }

    #[test]
    fn rejects_malformed_addresses() {
        for input in ["", "gimli", "gimli@@roleparty.app", "Gimli <gimli@roleparty.app>"] {
            assert_eq!(parsed(input), None, "{input}");
        }
    }
}
