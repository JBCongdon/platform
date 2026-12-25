//! Plot relationship sidecar for the OpenTDF authorization service.
//!
//! The service starts one long-lived process (authorization
//! `relationship_engine.command`) and speaks the protocol in
//! service/internal/plotrelations: one JSON request per stdin line, one JSON
//! response per stdout line. The loop and its flags are Plot's:
//!
//! - `--store PATH` saves every commit to a Keep log and reopens it on start,
//!   so the policy graph survives restarts;
//! - `--retain N` bounds the revisions kept in memory for pinned reads;
//! - `--checkpoint-every N` sets how often the log is rewritten as one
//!   checkpoint.
//!
//! The process exits nonzero if a commit cannot be saved; the service restarts
//! it from the log and reconciles with a complete sync.

fn main() -> std::process::ExitCode {
    plot::kernel::relations::serve_stdio(std::env::args().skip(1))
}
