//! A minimal parser for database connection URIs:
//! `scheme://[user[:password]@]hosts[/path][?query]`.
//!
//! Generic URL parsers reject the multi-host form that Postgres and MongoDB
//! both allow (`mongodb://h1:27017,h2:27017/?replicaSet=rs0`), so this only
//! splits the URI into parts and leaves `hosts` as an opaque string.

use percent_encoding::{NON_ALPHANUMERIC, percent_decode_str, utf8_percent_encode};

#[derive(Debug, PartialEq, Eq)]
pub struct ConnectionUri<'a> {
    pub scheme: &'a str,
    /// Still percent-encoded.
    pub user: Option<&'a str>,
    /// Still percent-encoded.
    pub password: Option<&'a str>,
    pub hosts: &'a str,
    /// The path without its leading `/`, still percent-encoded. Empty if absent.
    pub path: &'a str,
    /// The query without its leading `?`. Empty if absent.
    pub query: &'a str,
}

impl<'a> ConnectionUri<'a> {
    pub fn parse(uri: &'a str) -> Option<Self> {
        let (scheme, after_scheme) = uri.split_once("://")?;
        let authority_end = after_scheme.find(['/', '?']).unwrap_or(after_scheme.len());
        let (authority, rest) = after_scheme.split_at(authority_end);

        // Userinfo ends at the *last* '@': passwords sometimes contain an
        // unencoded '@', hostnames never do.
        let (userinfo, hosts) = match authority.rfind('@') {
            Some(i) => (Some(&authority[..i]), &authority[i + 1..]),
            None => (None, authority),
        };
        let (user, password) = match userinfo {
            Some(info) => match info.split_once(':') {
                Some((u, p)) => (Some(u), Some(p)),
                None => (Some(info), None),
            },
            None => (None, None),
        };

        let (path, query) = match rest.split_once('?') {
            Some((p, q)) => (p, q),
            None => (rest, ""),
        };
        let path = path.strip_prefix('/').unwrap_or(path);

        if scheme.is_empty() || hosts.is_empty() {
            return None;
        }
        Some(Self { scheme, user: user.filter(|u| !u.is_empty()), password, hosts, path, query })
    }

    /// The password, percent-decoded.
    pub fn decoded_password(&self) -> Option<String> {
        self.password.map(|p| percent_decode_str(p).decode_utf8_lossy().into_owned())
    }

    /// The URI with the password replaced by `****`: safe to show and log.
    pub fn redacted(&self) -> String {
        self.build(self.password.map(|_| "****"), self.path)
    }

    /// The URI without a password and with `database` as its path. Used for
    /// pg_dump, which then gets the password through `PGPASSWORD` instead of
    /// on its command line.
    pub fn without_password_for_database(&self, database: &str) -> String {
        let encoded = utf8_percent_encode(database, NON_ALPHANUMERIC).to_string();
        self.build(None, &encoded)
    }

    fn build(&self, password: Option<&str>, path: &str) -> String {
        let mut out = format!("{}://", self.scheme);
        if let Some(user) = self.user {
            out.push_str(user);
            if let Some(p) = password {
                out.push(':');
                out.push_str(p);
            }
            out.push('@');
        }
        out.push_str(self.hosts);
        if !path.is_empty() || !self.query.is_empty() {
            out.push('/');
            out.push_str(path);
        }
        if !self.query.is_empty() {
            out.push('?');
            out.push_str(self.query);
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_full_uri() {
        let u = ConnectionUri::parse("postgres://bob:p%40ss@db.example.com:5432/app?sslmode=require").unwrap();
        assert_eq!(u.scheme, "postgres");
        assert_eq!(u.user, Some("bob"));
        assert_eq!(u.password, Some("p%40ss"));
        assert_eq!(u.decoded_password().as_deref(), Some("p@ss"));
        assert_eq!(u.hosts, "db.example.com:5432");
        assert_eq!(u.path, "app");
        assert_eq!(u.query, "sslmode=require");
    }

    #[test]
    fn parses_multi_host_and_srv() {
        let u = ConnectionUri::parse("mongodb://u:p@h1:27017,h2:27017/?replicaSet=rs0").unwrap();
        assert_eq!(u.hosts, "h1:27017,h2:27017");
        assert_eq!(u.path, "");
        assert_eq!(u.query, "replicaSet=rs0");

        let u = ConnectionUri::parse("mongodb+srv://cluster0.abc.mongodb.net").unwrap();
        assert_eq!(u.user, None);
        assert_eq!(u.hosts, "cluster0.abc.mongodb.net");
    }

    #[test]
    fn unencoded_at_in_password() {
        let u = ConnectionUri::parse("postgres://bob:p@ss@host/db").unwrap();
        assert_eq!(u.password, Some("p@ss"));
        assert_eq!(u.hosts, "host");
    }

    #[test]
    fn redacts_password() {
        let u = ConnectionUri::parse("mongodb+srv://u:secret@c.example.net/?retryWrites=true").unwrap();
        assert_eq!(u.redacted(), "mongodb+srv://u:****@c.example.net/?retryWrites=true");
        let u = ConnectionUri::parse("postgres://u@h/db").unwrap();
        assert_eq!(u.redacted(), "postgres://u@h/db");
    }

    #[test]
    fn replaces_database_and_drops_password() {
        let u = ConnectionUri::parse("postgresql://u:pw@h1,h2/old?sslmode=verify-full").unwrap();
        assert_eq!(
            u.without_password_for_database("my db"),
            "postgresql://u@h1,h2/my%20db?sslmode=verify-full"
        );
    }

    #[test]
    fn rejects_garbage() {
        assert!(ConnectionUri::parse("not a uri").is_none());
        assert!(ConnectionUri::parse("postgres://").is_none());
        assert!(ConnectionUri::parse("postgres://u:p@/db").is_none());
    }
}
