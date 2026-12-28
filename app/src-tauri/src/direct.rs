//! Direct-path gate: screen frames are only sent while iroh's selected path is
//! a direct IP path. The relay is for setting up the connection (hole punching),
//! never for carrying video.

use std::time::Duration;

use futures_util::StreamExt;
use iroh::endpoint::Connection;

/// How long hole punching gets before the session is refused.
pub const PUNCH_TIMEOUT: Duration = Duration::from_secs(20);

pub const NO_DIRECT_PATH: &str =
    "Could not open a direct connection between the two computers. Video is never sent through a server.";
pub const DIRECT_PATH_LOST: &str =
    "The direct connection was lost. The session ended rather than send video through a server.";

/// Resolve once "the selected path is a direct IP path" equals `direct`.
/// Never resolves if the connection closes first, so race it against
/// `conn.closed()`.
pub async fn wait_for(conn: &Connection, direct: bool) {
    let mut snapshots = conn.paths_stream();
    while let Some(paths) = snapshots.next().await {
        if paths.iter().any(|p| p.is_selected() && p.is_ip()) == direct {
            return;
        }
    }
    std::future::pending::<()>().await
}
