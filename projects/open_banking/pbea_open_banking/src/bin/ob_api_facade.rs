use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use anyhow::Context;
use pbea_open_banking::facade::{FacadeState, FacadeWorkerConfig, build_router};
use pbea_open_banking::planes::{BindingMode, BlameMode};
use pbea_open_banking::runtime::OsBackendChoice;

fn default_repo_root() -> PathBuf {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    manifest_dir
        .ancestors()
        .nth(3)
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from("."))
}

fn sibling_bin(dir: &Path, name: &str) -> PathBuf {
    #[cfg(windows)]
    let file = format!("{name}.exe");
    #[cfg(not(windows))]
    let file = name.to_owned();
    dir.join(file)
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let repo_root = default_repo_root();
    let mut protocol_root = repo_root.join("projects/open_banking/resources/protocol");
    let mut data_root = std::env::temp_dir().join("pbea_open_banking_data");
    let mut listen: SocketAddr = "127.0.0.1:8080".parse()?;
    let mut relay_upstream: Option<SocketAddr> = None;
    let mut bin_dir = std::env::current_exe()?
        .parent()
        .context("missing exe dir")?
        .to_path_buf();
    let mut repo_override: Option<PathBuf> = None;

    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--repo-root" => {
                repo_override = Some(PathBuf::from(
                    args.next().context("--repo-root requires path")?,
                ));
            }
            "--protocol-root" => {
                protocol_root =
                    PathBuf::from(args.next().context("--protocol-root requires path")?);
            }
            "--data-root" => {
                data_root = PathBuf::from(args.next().context("--data-root requires dir")?);
            }
            "--listen" => {
                listen = args
                    .next()
                    .context("--listen requires host:port")?
                    .parse()?;
            }
            "--relay-upstream" => {
                relay_upstream = Some(
                    args.next()
                        .context("--relay-upstream requires host:port")?
                        .parse()?,
                );
            }
            "--worker-bin-dir" => {
                bin_dir = PathBuf::from(args.next().context("--worker-bin-dir requires path")?);
            }
            other => anyhow::bail!("unknown argument `{other}`"),
        }
    }

    let final_repo_root = repo_override.unwrap_or(repo_root);
    let cfg = FacadeWorkerConfig {
        repo_root: final_repo_root,
        protocol_root,
        data_root,
        query_worker_bin: sibling_bin(&bin_dir, "ob-query-worker"),
        transfer_executor_bin: sibling_bin(&bin_dir, "ob-transfer-executor"),
        relay_worker_bin: sibling_bin(&bin_dir, "ob-kftc-gateway-relay"),
        relay_upstream,
        binding_mode: BindingMode::WholePolicy,
        blame_mode: BlameMode::NoBlame,
        os_backend: OsBackendChoice::Auto,
        clock_now: None,
    };

    let state = FacadeState::start(&cfg).await?;
    let app = build_router(state.clone());
    let listener = tokio::net::TcpListener::bind(listen).await?;
    println!("[ob-api-facade] listening on http://{listen}");
    axum::serve(listener, app).await?;
    state.shutdown_all().await;
    Ok(())
}
