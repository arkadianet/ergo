//! One rule for the query names of every native route: a name its
//! documentation does not list is refused, so a typing error does not pass for
//! an answer to another question. Only the probes take any: load balancers add
//! names of their own, and a refused probe would take the node out of service.

use std::collections::HashMap;
use std::sync::Arc;

use axum::body::Body;
use axum::extract::{MatchedPath, Query, State};
use axum::http::{Method, Request};
use axum::middleware::Next;
use axum::response::Response;

use super::error::{v1_error, Reason};

const PROBES: [&str; 2] = ["/api/v1/node/liveness", "/api/v1/node/readiness"];

/// The documented query names by path and method.
pub(crate) struct QueryNames(HashMap<(String, String), Vec<String>>);

impl QueryNames {
    pub(crate) fn of(document: &utoipa::openapi::OpenApi) -> Arc<Self> {
        let paths = serde_json::to_value(&document.paths).expect("OpenAPI paths serialize");
        let mut names = HashMap::new();
        let paths = paths.as_object().into_iter().flatten();
        for (path, item) in paths.filter(|(path, _)| !PROBES.contains(&path.as_str())) {
            for (method, operation) in item.as_object().into_iter().flatten() {
                if !operation.is_object() {
                    continue;
                }
                let parameters = operation["parameters"].as_array().into_iter().flatten();
                let query = parameters
                    .filter(|parameter| parameter["in"] == "query")
                    .filter_map(|parameter| parameter["name"].as_str())
                    .map(str::to_owned);
                names.insert((path.clone(), method.clone()), query.collect());
            }
        }
        Arc::new(Self(names))
    }

    /// The first name `req` sends that its route does not take, and those it
    /// does. A route without documentation is let through.
    fn unknown(&self, req: &Request<Body>) -> Option<(String, &[String])> {
        let method = match req.method() {
            &Method::HEAD => "get".to_owned(),
            method => method.as_str().to_ascii_lowercase(),
        };
        let path = req.extensions().get::<MatchedPath>()?.as_str().to_owned();
        let known = self.0.get(&(path, method))?;
        let Query(sent) = Query::<Vec<(String, String)>>::try_from_uri(req.uri()).ok()?;
        let (name, _) = sent.into_iter().find(|(name, _)| !known.contains(name))?;
        Some((name, known))
    }
}

pub(crate) async fn refuse_unknown_names(
    State(names): State<Arc<QueryNames>>,
    req: Request<Body>,
    next: Next,
) -> Response {
    if let Some((name, known)) = names.unknown(&req) {
        let name: String = name.chars().take(64).collect();
        let known = if known.is_empty() {
            "this address takes no query parameters".to_owned()
        } else {
            format!("this address takes: {}", known.join(", "))
        };
        return v1_error(
            Reason::InvalidParams,
            format!("unknown query parameter `{name}`"),
            known,
        );
    }
    next.run(req).await
}
