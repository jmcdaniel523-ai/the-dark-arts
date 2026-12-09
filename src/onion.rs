//! Onion addresses and the circuit model.
//!
//! The reference program reaches `.onion` addresses by talking to an anonymity
//! daemon it starts locally. This rebuild does not ship or start one, so it
//! never joins the network. What it does instead is keep the *rules* and the
//! *isolation model* real, and generate a route it can honestly label a
//! stand-in.

use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash, Hasher};

/// A parsed web address.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Address {
    pub scheme: String,
    pub host: String,
    pub port: Option<u16>,
    pub path: String,
}

impl Address {
    /// Read a typed address. A bare word is treated as a search, like the
    /// reference program does.
    pub fn parse(input: &str) -> Result<Address, String> {
        let trimmed = input.trim();
        if trimmed.is_empty() {
            return Err("Enter an address.".to_string());
        }

        // A scheme, if there is one.
        let (scheme, rest) = match trimmed.find("://") {
            Some(i) => (
                trimmed[..i].to_ascii_lowercase(),
                trimmed[i + 3..].to_string(),
            ),
            None => ("http".to_string(), trimmed.to_string()),
        };

        if scheme != "http" && scheme != "https" {
            return Err(format!(
                "{scheme}:// is not a web address this shell opens."
            ));
        }

        // Cut the path off, then the port.
        let (authority, path) = match rest.find('/') {
            Some(i) => (rest[..i].to_string(), rest[i..].to_string()),
            None => (rest.clone(), "/".to_string()),
        };

        let (host, port) = match authority.rsplit_once(':') {
            Some((h, p)) => match p.parse::<u16>() {
                Ok(port) => (h.to_string(), Some(port)),
                Err(_) => (authority.clone(), None),
            },
            None => (authority.clone(), None),
        };

        if host.is_empty() {
            return Err("That address has no host.".to_string());
        }

        Ok(Address {
            scheme,
            host: host.to_ascii_lowercase(),
            port,
            path,
        })
    }

    /// An onion address is a host ending in `.onion`.
    pub fn is_onion(&self) -> bool {
        self.host == "onion" || self.host.ends_with(".onion")
    }

    /// Onion addresses count as secure even over plain http, and so does
    /// anything already using https.
    pub fn is_secure(&self) -> bool {
        self.scheme == "https" || self.is_onion()
    }

    /// The first-party site this address belongs to. This is the unit the
    /// reference program isolates storage and routes by.
    pub fn first_party(&self) -> &str {
        &self.host
    }

    /// How the address should be shown.
    pub fn display(&self) -> String {
        match self.port {
            Some(port) => format!("{}://{}:{}{}", self.scheme, self.host, port, self.path),
            None => format!("{}://{}{}", self.scheme, self.host, self.path),
        }
    }
}

/// One hop on a route.
#[derive(Clone, Debug)]
pub struct Hop {
    pub kind: HopKind,
    /// A short made-up name, so the shape of a route is visible.
    pub name: String,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum HopKind {
    Guard,
    Middle,
    Exit,
    OnionService,
}

impl HopKind {
    pub fn label(self) -> &'static str {
        match self {
            HopKind::Guard => "guard",
            HopKind::Middle => "middle",
            HopKind::Exit => "exit",
            HopKind::OnionService => "onion service",
        }
    }
}

/// A whole route for one site.
#[derive(Clone, Debug)]
pub struct Circuit {
    pub hops: Vec<Hop>,
    pub for_onion: bool,
    pub first_party: String,
}

impl Circuit {
    /// Build a route for a site. A normal site gets a guard, three middles and
    /// an exit. An onion site gets a guard, three middles and then the onion
    /// service itself — there is no exit relay, because the service is the
    /// last hop. The names are generated from the site name so that the same
    /// site always shows the same route until it is replaced.
    ///
    /// The number of middle relays is the sheet's, not a fixed three, so the
    /// sheet is what decides the shape of a route.
    pub fn build_with(first_party: &str, for_onion: bool, middles: usize) -> Circuit {
        let mut hops = Vec::new();
        hops.push(Hop {
            kind: HopKind::Guard,
            name: relay_name(first_party, "guard"),
        });
        for i in 0..middles {
            hops.push(Hop {
                kind: HopKind::Middle,
                name: relay_name(first_party, &format!("middle{i}")),
            });
        }
        hops.push(Hop {
            kind: if for_onion {
                HopKind::OnionService
            } else {
                HopKind::Exit
            },
            name: relay_name(first_party, "exit"),
        });

        Circuit {
            hops,
            for_onion,
            first_party: first_party.to_string(),
        }
    }

    /// Three middles, as the reference program's routes have.
    pub fn build(first_party: &str, for_onion: bool) -> Circuit {
        Circuit::build_with(first_party, for_onion, 3)
    }

    /// How many relays stand between the person and the far end.
    pub fn relay_count(&self) -> usize {
        self.hops
            .iter()
            .filter(|h| h.kind != HopKind::OnionService)
            .count()
    }

    /// A one-line description of the route.
    pub fn path_line(&self) -> String {
        self.hops
            .iter()
            .map(|h| format!("{} ({})", h.name, h.kind.label()))
            .collect::<Vec<_>>()
            .join("  →  ")
    }
}

/// Make up a stable relay name for a site and position.
fn relay_name(seed: &str, position: &str) -> String {
    const SYLLABLES: [&str; 12] = [
        "ar", "bo", "cal", "dun", "el", "fa", "gor", "hal", "iv", "jun", "kor", "lum",
    ];
    let mut hasher = DefaultHasher::new();
    seed.hash(&mut hasher);
    position.hash(&mut hasher);
    let mut n = hasher.finish();

    let mut name = String::new();
    for _ in 0..3 {
        name.push_str(SYLLABLES[(n % SYLLABLES.len() as u64) as usize]);
        n /= SYLLABLES.len() as u64;
    }
    // A four-digit number, so names look like relay names without copying any.
    format!("{name}{:04}", n % 10000)
}

/// A saved key for an onion service that asks for one. The reference program
/// keeps these across a New Identity.
#[derive(Clone, Debug)]
pub struct SavedKey {
    pub service: String,
    pub key: String,
}

/// The connection stage the shell is in. The reference program calls this its
/// bootstrap.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Stage {
    NotConnected,
    Connecting,
    Connected,
}

impl Stage {
    pub fn label(self) -> &'static str {
        match self {
            Stage::NotConnected => "Not connected",
            Stage::Connecting => "Connecting…",
            // "Connected" on its own would overclaim: no network is joined.
            Stage::Connected => "Connected (stand-in)",
        }
    }
}

/// The steps a connection passes through, with the share of the way each one
/// is reached. Used to draw a progress line.
pub const BOOTSTRAP_STEPS: [(&str, u8); 6] = [
    ("Starting", 5),
    ("Loading network settings", 15),
    ("Handshaking with the first relay", 45),
    ("Building a route", 75),
    ("Opening the connection", 90),
    ("Connected", 100),
];

/// Which step a percentage falls in.
pub fn step_for(percent: u8) -> &'static str {
    BOOTSTRAP_STEPS
        .iter()
        .rev()
        .find(|(_, at)| *at <= percent)
        .map(|(name, _)| *name)
        .unwrap_or("Starting")
}
