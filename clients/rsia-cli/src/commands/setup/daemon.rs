//! Starting the daemon through the user service (spec 134 §4.3, spec 42).
//!
//! Answering `y` at the daemon prompt installs the service unit and waits for
//! the socket. There is no separate detached process: the service manager is
//! the only supervision path (spec 42 §3 rule 4).

use std::path::Path;

use rsia_client::Client;

use crate::cli::GlobalArgs;
use crate::commands::service::{
    POLL_INTERVAL, START_TIMEOUT, ServiceControl, ServiceError, UnitConflict, service_to_install,
};
use crate::commands::{CliError, connect_one_shot};

/// Install the user service for `root` and return a client connected to it.
///
/// # Errors
///
/// [`CliError::Unavailable`] for every service failure; init reports the
/// message and exits 3.
pub async fn start(root: &Path, connection: &GlobalArgs) -> Result<Client, CliError> {
    let service = service_to_install(root).map_err(service_cli_error)?;
    if matches!(
        service.unit_conflict().map_err(service_cli_error)?,
        UnitConflict::Differs
    ) {
        return Err(CliError::Unavailable(format!(
            "unit file {} already exists with different contents; run `rsia service install --force`",
            service.unit_path().display()
        )));
    }
    service.install().await.map_err(service_cli_error)?;
    wait_for_socket(connection).await
}

fn service_cli_error(error: ServiceError) -> CliError {
    CliError::Unavailable(error.to_string())
}

async fn wait_for_socket(connection: &GlobalArgs) -> Result<Client, CliError> {
    let deadline = tokio::time::Instant::now() + START_TIMEOUT;
    loop {
        match connect_one_shot(connection).await {
            Ok(client) => return Ok(client),
            Err(error) => {
                if tokio::time::Instant::now() >= deadline {
                    return Err(error);
                }
                tokio::time::sleep(POLL_INTERVAL).await;
            }
        }
    }
}
