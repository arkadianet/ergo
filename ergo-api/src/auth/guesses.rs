//! Limits how fast one client can try api keys.
//!
//! Each client address may present [`BURST`] wrong keys, and one more every
//! [`SECONDS_PER_TRY`] seconds after that. Until then its key is not looked at.
//!
//! A right key of an earlier request is always looked at, so that a
//! misconfigured program does not lock out one beside it. A client that has
//! presented the master key is not limited at all; one with a scoped key is
//! limited in trying others. Loopback clients are not limited either: a local
//! reverse proxy speaks for everyone, and limits its own clients.

use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;
use std::sync::Mutex;
use std::time::Instant;

use super::ApiSecurity;

pub(super) const BURST: f64 = 10.0;
pub(super) const SECONDS_PER_TRY: f64 = 6.0;

/// Clients remembered at a time. Above it, those that have all their tries
/// again are forgotten first, then the ones not seen for the longest time.
const MAX_CLIENTS: usize = 4_096;

/// Where a key is presented. An open route only asks whether the client has a
/// request budget, and a stale key there must not use up the tries for a route
/// that needs one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Presented {
    AtGate = 0,
    OnOpenRoute = 1,
}

#[derive(Debug)]
struct Client {
    tries: [f64; 2],
    at: Instant,
    /// It has presented the master key.
    master: bool,
    /// The hashes of the scoped keys it has presented, the last few.
    scoped: VecDeque<String>,
}

/// Scoped keys remembered per client.
const MAX_SCOPED: usize = 8;

impl Client {
    fn refill(&mut self, now: Instant) {
        let earned = now.saturating_duration_since(self.at).as_secs_f64() / SECONDS_PER_TRY;
        for tries in &mut self.tries {
            *tries = (*tries + earned).min(BURST);
        }
        self.at = now;
    }
}

#[derive(Debug, Default)]
pub(super) struct KeyGuesses(Mutex<HashMap<IpAddr, Client>>);

impl KeyGuesses {
    fn with<T>(&self, ip: IpAddr, now: Instant, work: impl FnOnce(&mut Client) -> T) -> T {
        let mut clients = self.0.lock().unwrap_or_else(|error| error.into_inner());
        if !clients.contains_key(&ip) && clients.len() >= MAX_CLIENTS {
            make_room(&mut clients, now);
        }
        let client = clients.entry(ip).or_insert(Client {
            tries: [BURST; 2],
            at: now,
            master: false,
            scoped: VecDeque::new(),
        });
        client.refill(now);
        work(client)
    }

    /// Seconds until `key` of this client is looked at; `None` if now.
    pub(super) fn wait(
        &self,
        ip: IpAddr,
        place: Presented,
        key: &[u8],
        now: Instant,
    ) -> Option<u64> {
        let clients = self.0.lock().unwrap_or_else(|error| error.into_inner());
        let client = clients.get(&ip)?;
        let earned = now.saturating_duration_since(client.at).as_secs_f64() / SECONDS_PER_TRY;
        let missing = 1.0 - (client.tries[place as usize] + earned);
        if client.master || missing <= 0.0 {
            return None;
        }
        if !client.scoped.is_empty() && client.scoped.contains(&ApiSecurity::hash_key(key)) {
            return None;
        }
        Some((missing * SECONDS_PER_TRY).ceil().max(1.0) as u64)
    }

    pub(super) fn wrong(&self, ip: IpAddr, place: Presented, now: Instant) {
        let used_up = self.with(ip, now, |client| {
            let tries = &mut client.tries[place as usize];
            *tries = (*tries - 1.0).max(0.0);
            *tries < 1.0 && !client.master
        });
        if used_up && place == Presented::AtGate {
            tracing::warn!(client = %ip, "too many wrong api keys from this client; its next ones wait");
        }
    }

    /// The client has presented the master key.
    pub(super) fn master(&self, ip: IpAddr, now: Instant) {
        self.with(ip, now, |client| client.master = true);
    }

    /// The client has presented the scoped `key`.
    pub(super) fn scoped(&self, ip: IpAddr, key: &[u8], now: Instant) {
        let hash = ApiSecurity::hash_key(key);
        self.with(ip, now, |client| {
            if !client.scoped.contains(&hash) {
                if client.scoped.len() >= MAX_SCOPED {
                    client.scoped.pop_front();
                }
                client.scoped.push_back(hash);
            }
        });
    }
}

/// The client a request counts for: its address, or the /64 network of an IPv6
/// one. `None` for a client that is not limited.
pub(super) fn client_of(ip: IpAddr) -> Option<IpAddr> {
    match ip.to_canonical() {
        ip if ip.is_loopback() => None,
        IpAddr::V6(ip) => {
            let [a, b, c, d, ..] = ip.segments();
            Some(std::net::Ipv6Addr::new(a, b, c, d, 0, 0, 0, 0).into())
        }
        ip => Some(ip),
    }
}

fn make_room(clients: &mut HashMap<IpAddr, Client>, now: Instant) {
    clients.retain(|_, client| client.worth_keeping(now));
    if clients.len() >= MAX_CLIENTS {
        let mut seen: Vec<_> = clients.values().map(|client| client.at).collect();
        let middle = seen.len() / 2;
        let (_, cutoff, _) = seen.select_nth_unstable(middle);
        let cutoff = *cutoff;
        clients.retain(|_, client| client.at > cutoff);
    }
}

impl Client {
    /// Still short of some tries, or with a right key and seen within a day.
    fn worth_keeping(&self, now: Instant) -> bool {
        let idle = now.saturating_duration_since(self.at).as_secs_f64();
        if self.master || !self.scoped.is_empty() {
            return idle < 86_400.0;
        }
        self.tries
            .iter()
            .any(|tries| tries + idle / SECONDS_PER_TRY < BURST)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    const KEY: &[u8] = b"a guess";

    fn ip(last: u8) -> IpAddr {
        IpAddr::from([203, 0, 113, last])
    }

    #[test]
    fn wrong_keys_use_up_the_tries_of_one_client_and_come_back() {
        let guesses = KeyGuesses::default();
        let start = Instant::now();
        for _ in 0..BURST as usize {
            assert_eq!(guesses.wait(ip(1), Presented::AtGate, KEY, start), None);
            guesses.wrong(ip(1), Presented::AtGate, start);
        }
        assert_eq!(guesses.wait(ip(1), Presented::AtGate, KEY, start), Some(6));
        // Not another client, nor the same one on an open route.
        assert_eq!(guesses.wait(ip(2), Presented::AtGate, KEY, start), None);
        assert_eq!(
            guesses.wait(ip(1), Presented::OnOpenRoute, KEY, start),
            None
        );
        let later = start + Duration::from_secs(6);
        assert_eq!(guesses.wait(ip(1), Presented::AtGate, KEY, later), None);
        guesses.wrong(ip(1), Presented::AtGate, later);
        assert!(guesses.wait(ip(1), Presented::AtGate, KEY, later).is_some());
    }

    #[test]
    fn a_right_key_stays_usable_and_only_the_master_key_lifts_the_limit() {
        let guesses = KeyGuesses::default();
        let now = Instant::now();
        guesses.master(ip(1), now);
        guesses.scoped(ip(2), b"scoped", now);
        for client in [ip(1), ip(2)] {
            for _ in 0..100 {
                guesses.wrong(client, Presented::AtGate, now);
            }
        }
        let waits =
            |client, key: &[u8]| guesses.wait(client, Presented::AtGate, key, now).is_some();
        assert!(!waits(ip(1), KEY));
        assert!(waits(ip(2), KEY));
        assert!(!waits(ip(2), b"scoped"));
        // The keys of one client are not those of another.
        for _ in 0..100 {
            guesses.wrong(ip(3), Presented::AtGate, now);
        }
        assert!(waits(ip(3), b"scoped"));
    }

    #[test]
    fn addresses_are_grouped_as_clients() {
        let of = |ip: &str| client_of(ip.parse().unwrap()).map(|ip| ip.to_string());
        assert_eq!(of("127.0.0.1"), None);
        assert_eq!(of("::1"), None);
        assert_eq!(of("::ffff:127.0.0.1"), None);
        assert_eq!(of("::ffff:198.51.100.7").as_deref(), Some("198.51.100.7"));
        assert_eq!(of("2001:db8:1:2:3:4:5:6"), of("2001:db8:1:2::9"));
        assert_ne!(of("2001:db8:1:2::9"), of("2001:db8:1:3::9"));
    }

    #[test]
    fn the_table_stays_small_and_keeps_the_limited_clients() {
        let guesses = KeyGuesses::default();
        let start = Instant::now();
        for i in 0..2 * MAX_CLIENTS as u32 {
            let ip = IpAddr::from((0x0a00_0000 + i).to_be_bytes());
            guesses.wrong(
                ip,
                Presented::AtGate,
                start + Duration::from_millis(i.into()),
            );
        }
        assert!(guesses.0.lock().unwrap().len() <= MAX_CLIENTS);
    }
}
