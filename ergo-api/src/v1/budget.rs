//! What a request of the native API costs beyond the weight of its class.
//!
//! The class says what kind of work a route does; how much of it depends on the
//! request: a page of ten headers or of a thousand, one token's holders or a
//! pool scan per filter. This table counts that work in rows, as the budget of
//! the Scala-compatible routes does (`server::compat_limits`): a row is about
//! one box, header or lookup. A page of the usual size costs its class only.

use axum::body::Body;
use axum::extract::{MatchedPath, Query};
use axum::http::{header::CONTENT_LENGTH, Request};

/// Rows one token covers, and rows the weight of the class covers.
const ROWS_PER_TOKEN: u64 = 64;
/// Shortest encoding of one id in a JSON array: 64 hex digits, two quotes and
/// a comma.
const JSON_ID_BYTES: u64 = 67;
/// Most ids a route takes; a longer body is refused.
const MAX_IDS: u64 = 200;

/// Tokens to charge on top of the class.
pub(crate) fn extra_tokens(req: &Request<Body>) -> f64 {
    let Some(route) = req.extensions().get::<MatchedPath>() else {
        return 0.0;
    };
    let names = Query::<Vec<(String, String)>>::try_from_uri(req.uri());
    let bytes = req
        .headers()
        .get(CONTENT_LENGTH)
        .and_then(|length| length.to_str().ok()?.parse::<u64>().ok());
    let asked = Asked {
        query: names.map_or_else(|_| Vec::new(), |Query(names)| names),
        // Without a length the ids are not known yet.
        ids: bytes.map_or(MAX_IDS, |bytes| (bytes / JSON_ID_BYTES).min(MAX_IDS)),
    };
    let beyond = rows(route.as_str(), &asked).saturating_sub(ROWS_PER_TOKEN);
    beyond as f64 / ROWS_PER_TOKEN as f64
}

/// What a request asks for, read as leniently as possible: the handler refuses
/// what is malformed.
#[derive(Default)]
struct Asked {
    query: Vec<(String, String)>,
    ids: u64,
}

impl Asked {
    fn get(&self, name: &str) -> Option<&str> {
        let (_, value) = self.query.iter().find(|(key, _)| key == name)?;
        Some(value)
    }

    /// A number in any spelling the handler takes: `01` is 1 there too.
    fn number(&self, name: &str) -> Option<u64> {
        self.get(name)?.parse().ok()
    }

    /// The page size the handler comes to.
    fn page(&self, name: &str, default: u64, most: u64) -> u64 {
        let asked = self.number(name);
        asked.map_or(default, |asked| asked.clamp(1, most))
    }

    /// Rows of a height series: neighbours are read as one range, points with
    /// a distance between them one by one.
    fn series(&self, most: u64) -> u64 {
        let apart = matches!(self.get("resolution"), Some("hour" | "day"))
            || self.number("step").is_some_and(|step| step != 1);
        if apart {
            self.page("limit", 720, most.min(1_024))
        } else {
            self.page("limit", 720, most) / 4
        }
    }
}

fn rows(route: &str, asked: &Asked) -> u64 {
    match route.strip_prefix("/api/v1/").unwrap_or(route) {
        "chain/headers" => asked.page("limit", 100, 1_000),
        // Each needs the whole block once; the summary is kept.
        "chain/blocks" => asked.page("limit", 25, 200) * 4,
        "chain/blocks/by-ids" => asked.ids * 64,
        "boxes/by-address/{address}"
        | "boxes/by-ergo-tree"
        | "boxes/by-template/{template_hash}"
        | "boxes/by-token/{token_id}" => asked.page("limit", 20, 500),
        // The path to a box and its bytes.
        "boxes/proofs" => asked.ids * 2,
        // The total walks the whole range.
        "boxes/storage-rent" => 256 + asked.page("limit", 100, 1_000),
        // Up to 50,000 boxes, once per token and block.
        "tokens/{token_id}/holders" => 512,
        // With the inputs of each transaction.
        "addresses/{address}/transactions" => asked.page("limit", 20, 500) * 8,
        // Every filter reads the whole pool.
        "mempool/transactions" => {
            let filters = ["address", "ergo_tree", "token", "box"];
            let scans = filters.iter().filter(|name| asked.get(name).is_some());
            asked.page("limit", 50, 200) + scans.count() as u64 * 256
        }
        "stats/difficulty" | "stats/supply" => asked.series(16_384),
        // And the transactions of each block once.
        "stats/fees" => asked.series(1_024) + asked.page("limit", 720, 1_024),
        "mining/miner-stats" => asked.page("window", 720, 16_384) / 4,
        // A limit above 1,024 is refused, not lowered.
        "events/replay" => match asked.page("limit", 100, u64::MAX) {
            limit @ ..=1_024 => limit,
            _ => 0,
        },
        _ => 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tokens(route: &str, query: &[(&str, &str)], ids: u64) -> u64 {
        let query = query.iter().map(|(k, v)| (k.to_string(), v.to_string()));
        let asked = Asked {
            query: query.collect(),
            ids,
        };
        rows(&format!("/api/v1/{route}"), &asked).saturating_sub(ROWS_PER_TOKEN) / ROWS_PER_TOKEN
    }

    #[test]
    fn a_request_costs_what_it_asks_for() {
        for (route, query, expected) in [
            ("chain/headers", vec![], 0),
            ("chain/headers", vec![("limit", "1000")], 14),
            ("chain/headers", vec![("limit", "4000000")], 14),
            ("chain/blocks", vec![("limit", "10")], 0),
            ("chain/blocks", vec![("limit", "200")], 11),
            ("boxes/by-address/{address}", vec![], 0),
            ("boxes/by-address/{address}", vec![("limit", "500")], 6),
            ("tokens/{token_id}/holders", vec![], 7),
            ("mempool/transactions", vec![("limit", "50")], 0),
            ("mempool/transactions", vec![("address", "9")], 3),
            (
                "mempool/transactions",
                vec![
                    ("address", "9"),
                    ("token", "a"),
                    ("box", "b"),
                    ("ergo_tree", "c"),
                ],
                15,
            ),
            ("stats/supply", vec![], 1),
            ("stats/supply", vec![("limit", "16384")], 63),
            // At most 1024 points are looked up one by one.
            ("stats/supply", vec![("step", "2"), ("limit", "16384")], 15),
            // The handler reads a number, however it is written.
            ("stats/supply", vec![("step", "01"), ("limit", "16384")], 63),
            (
                "stats/supply",
                vec![("step", "+1"), ("limit", "016384")],
                63,
            ),
            ("mining/miner-stats", vec![("window", "016384")], 63),
            ("stats/difficulty", vec![("resolution", "day")], 10),
            ("stats/fees", vec![], 13),
            ("mining/miner-stats", vec![], 1),
            ("mining/miner-stats", vec![("window", "16384")], 63),
            ("node/sync", vec![("limit", "1000")], 0),
        ] {
            assert_eq!(tokens(route, &query, 0), expected, "{route} {query:?}");
        }
        assert_eq!(tokens("chain/blocks/by-ids", &[], 200), 199);
        assert_eq!(tokens("boxes/proofs", &[], 200), 5);
    }
}
