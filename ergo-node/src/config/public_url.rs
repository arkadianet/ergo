//! A REST address for other nodes. The listener can be on a different
//! machine or port behind a reverse proxy.

use std::net::SocketAddr;
use std::str::FromStr;

use ergo_p2p::peer_manager::is_routable_for_p2p;
use reqwest::Url;

/// A checked HTTP(S) origin that fits the REST peer feature.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublicRestUrl(String);

impl PublicRestUrl {
    pub fn as_str(&self) -> &str {
        &self.0
    }

    fn parse_with(
        raw: &str,
        resolve: impl FnOnce(&Url) -> std::io::Result<Vec<SocketAddr>>,
    ) -> Result<Self, &'static str> {
        // Check the authority before parsing. A URL parser can discard
        // whitespace, resolve dot segments and add an implicit root path.
        const SYNTAX: &str = "expected http://host or https://host with an optional port, without credentials, path, query or fragment";
        let (_, authority) = raw.split_once("://").ok_or(SYNTAX)?;
        if authority.is_empty()
            || authority.ends_with(':')
            || authority.contains(['/', '\\', '@', '?', '#', '%'])
            || raw.chars().any(|c| c.is_control() || c.is_whitespace())
        {
            return Err(SYNTAX);
        }
        let url = Url::parse(raw).map_err(|_| SYNTAX)?;
        if !matches!(url.scheme(), "http" | "https") || url.port() == Some(0) {
            return Err(SYNTAX);
        }
        if let Some(name) = url.domain() {
            let name = name.trim_end_matches('.');
            if !name.contains('.') || name.ends_with(".localhost") || name.ends_with(".local") {
                return Err("use a public IP address or a fully qualified public hostname");
            }
        }
        // Send the normalized host, so peers see the IP that we checked.
        // The wire length in RestApiUrlPeerFeature is one unsigned byte.
        let origin = url.origin().ascii_serialization();
        if raw.len() > u8::MAX as usize || origin.len() > u8::MAX as usize {
            return Err("the REST address must fit in 255 bytes");
        }
        let addresses = resolve(&url).map_err(|_| "could not resolve the public hostname")?;
        // Even a node that permits LAN peers must never advertise a private
        // REST address. Check every result, including mixed A/AAAA answers.
        if addresses.is_empty() || !addresses.iter().all(|a| is_routable_for_p2p(a, false)) {
            return Err("all addresses must be publicly routable");
        }
        Ok(Self(origin))
    }
}

impl FromStr for PublicRestUrl {
    type Err = &'static str;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        Self::parse_with(raw, |url| url.socket_addrs(|| None))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn public_rest_url_requires_an_http_origin() {
        for raw in [
            "",
            "1.1.1.1",
            "ftp://1.1.1.1",
            "http://",
            "http://1.1.1.1:",
            "https://1.1.1.1:0",
            "http://1.1.1.1:65536",
            "http://1.1.1.1/",
            "https://1.1.1.1/x/..",
            "https://1.1.1.1?key=value",
            "https://1.1.1.1#x",
            "http://user:secret@1.1.1.1",
            "http://@1.1.1.1",
            "http://1.1.1.1\\test",
            " https://1.1.1.1",
            "https://1.1.1.1\n",
            "http://localhost",
            "http://my.localhost.",
            "http://storage.local",
            "http://router",
        ] {
            assert!(
                PublicRestUrl::parse_with(raw, |_| panic!("unexpected lookup for {raw:?}"))
                    .is_err(),
                "{raw:?}"
            );
        }
    }

    #[test]
    fn public_rest_url_excludes_local_and_non_routable_ips() {
        for host in [
            "0.0.0.0",
            "127.0.0.1",
            "127.1",
            "0x7f000001",
            "10.0.0.1",
            "172.31.255.255",
            "192.168.1.1",
            "169.254.1.1",
            "100.64.0.1",
            "224.0.0.1",
            "192.0.2.1",
            "[::]",
            "[::1]",
            "[fc00::1]",
            "[fe80::1]",
            "[fec0::1]",
            "[ff02::1]",
            "[::ffff:192.168.0.1]",
            "[::ffff:7f00:1]",
            "[64:ff9b::10.0.0.1]",
            "[64:ff9b::7f00:1]",
            "[64:ff9b:1:2::8.8.8.8]",
            "[::192.168.1.2]",
            "[::ffff:0:169.254.0.1]",
            "[2002:ac10:1::1]",
        ] {
            assert!(
                format!("http://{host}:9053")
                    .parse::<PublicRestUrl>()
                    .is_err(),
                "{host}"
            );
        }
        for raw in [
            "http://8.8.8.8:9053",
            "https://[2606:4700:4700::1111]",
            "https://[64:ff9b::808:808]",
        ] {
            assert_eq!(raw.parse::<PublicRestUrl>().unwrap().as_str(), raw);
        }
    }

    #[test]
    fn public_rest_url_checks_every_dns_answer() {
        const URL: &str = "https://node.example:8443";
        let good: SocketAddr = "1.1.1.1:8443".parse().unwrap();
        let private: SocketAddr = "[fd00::1]:8443".parse().unwrap();
        assert_eq!(
            PublicRestUrl::parse_with(URL, |url| {
                assert_eq!(url.host_str(), Some("node.example"));
                Ok(vec![good])
            })
            .unwrap()
            .as_str(),
            URL
        );
        let translated: SocketAddr = "[64:ff9b::192.168.0.1]:8443".parse().unwrap();
        for answers in [
            vec![],
            vec![good, private],
            vec![private, good],
            vec![good, translated],
            vec![translated, good],
        ] {
            assert!(PublicRestUrl::parse_with(URL, |_| Ok(answers)).is_err());
        }
        assert!(
            PublicRestUrl::parse_with(URL, |_| Err(std::io::ErrorKind::NotFound.into())).is_err()
        );
    }

    #[test]
    fn public_rest_url_fits_the_unsigned_wire_length() {
        let label = "a".repeat(60);
        let max = format!("https://{label}.{label}.{label}.{label}.xyz");
        assert_eq!(max.len(), 255);
        let resolve = |_: &Url| Ok(vec!["1.1.1.1:443".parse().unwrap()]);
        assert_eq!(
            PublicRestUrl::parse_with(&max, resolve).unwrap().as_str(),
            max
        );
        assert!(PublicRestUrl::parse_with(&(max + "x"), resolve).is_err());
    }
}
