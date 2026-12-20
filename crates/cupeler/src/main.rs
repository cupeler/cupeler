use std::io::Write as _;

use cupeler::cli::{CliError, Command, execute, parse_args};
use cupeler_controller::logging::init_logging_with_filter;
use cupeler_controller::runtime::run_controller;
use futures::future;
use futures::pin_mut;

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };

    #[cfg(unix)]
    let term = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut sigterm) => {
                sigterm.recv().await;
            }
            Err(err) => {
                tracing::warn!(error = %err, "failed to install SIGTERM handler");
                future::pending::<()>().await;
            }
        }
    };

    #[cfg(not(unix))]
    let term = future::pending::<()>();

    pin_mut!(ctrl_c, term);
    let _ = future::select(ctrl_c, term).await;
    tracing::info!("shutdown signal received");
}

fn run_live_controller(args: cupeler::cli::RunArgs) -> i32 {
    let log_filter = args.log_filter;
    let config = args.to_runtime_config();
    if let Err(err) = init_logging_with_filter(config.log_format, log_filter) {
        let _ = writeln!(std::io::stderr(), "failed to initialize logging: {err}");
        return 1;
    }

    let rt = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(err) => {
            tracing::error!(error = %err, "failed to build tokio runtime");
            return 1;
        }
    };

    let result = rt.block_on(async move {
        let client = kube::Client::try_default()
            .await
            .map_err(|err| format!("failed to initialize Kubernetes client: {err}"))?;
        tracing::info!(
            namespace = ?config.namespace,
            controller_namespace = %config.controller_namespace,
            leader_elect = config.leader_elect,
            metrics_bind_addr = %config.metrics_bind_addr,
            concurrency = config.concurrency,
            "starting cupeler controller"
        );
        run_controller(config, client, shutdown_signal())
            .await
            .map_err(|err| err.to_string())
    });

    match result {
        Ok(()) => {
            tracing::info!("cupeler controller stopped cleanly");
            0
        }
        Err(err) => {
            tracing::error!(error = %err, "cupeler controller exited with error");
            1
        }
    }
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let code = match parse_args(args) {
        Ok(Command::Run(run_args)) => run_live_controller(*run_args),
        Ok(cmd) => match execute(cmd, &mut std::io::stdout()) {
            Ok(()) => 0,
            Err(err) => {
                let _ = writeln!(std::io::stderr(), "{err}");
                2
            }
        },
        Err(err @ (CliError::Usage(_) | CliError::Io(_) | CliError::Validation(_))) => {
            let _ = writeln!(std::io::stderr(), "{err}");
            2
        }
    };
    std::process::exit(code);
}
