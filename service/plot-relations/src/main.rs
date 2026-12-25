//! Plot relationship sidecar for the OpenTDF authorization service.
//!
//! The service starts one long-lived process (authorization
//! `relationship_engine.command`) and speaks the protocol in
//! service/internal/plotrelations: one JSON request per stdin line, one JSON
//! response per stdout line. Graph state lives in memory for the process
//! lifetime.

use std::io::{self, BufRead, Write};

use plot::kernel::relations::{RelationsServer, PROTOCOL_VERSION};
use serde_json::json;

fn main() {
    let mut server = RelationsServer::new();
    let stdin = io::stdin();
    let mut stdout = io::stdout().lock();
    for line in stdin.lock().lines() {
        let Ok(line) = line else { break };
        if line.trim().is_empty() {
            continue;
        }
        let response = match serde_json::from_str(&line) {
            Ok(request) => server.handle(&request),
            Err(error) => json!({
                "version": PROTOCOL_VERSION,
                "ok": false,
                "error": format!("request-not-decoded: {error}"),
            }),
        };
        if writeln!(stdout, "{response}")
            .and_then(|()| stdout.flush())
            .is_err()
        {
            break;
        }
    }
}
