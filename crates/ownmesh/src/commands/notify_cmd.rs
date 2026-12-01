//! `ownmesh notify`: local approval-notification settings (privacy default off).
//!
//! Settings live in `[notify]` of `config.toml`. Webhook endpoints are
//! credentials (many embed a token in the path), so their URLs go to the OS
//! keychain and the config records only `secret_ref = "keyring:notify/<id>"`
//! (see [`super::notify_webhook`]). A change is validated before the keychain
//! is touched, and a failed config save rolls the keychain back.
//! The daemon reads `[notify]` at start; changes apply after a restart.
//! Only desktop notifications are delivered by `ownmeshd` in this build;
//! webhook/webpush targets are recorded, and `notify test` can POST a test
//! event to a webhook from the CLI.

use super::notify_webhook::{
    load_webhooks, save_webhooks, store_then_persist, validate_webhook_url, PendingWebhook,
};
use crate::auth::open_secret_store;
use crate::cli::{Cli, NotifyCmd, NotifyKindArg};
use crate::output::{finish, Card, CliError, CommandOutput, Style, Table};
use ownmesh_client::{read_bounded, BoundedHttpClient};
use ownmesh_config::{
    load_config, save_config, valid_notify_target_id, NotifyTargetConfig, NotifyTargetKind,
    OwnMeshConfig, OwnMeshPaths, RESERVED_NOTIFY_TARGET_ID,
};
use ownmesh_domain::ExitCode;
use ownmesh_identity::SecretStore;
use ownmesh_notify::{select_backend, NotificationContent, NotifyStatus};
use serde_json::{json, Value};
use std::io::{IsTerminal, Read};
use std::ops::Deref;
use std::time::Duration;

const RESTART_HINT: &str = "restart the daemon to apply: `ownmesh service restart`";
/// `notify test` outcome for a stored URL that no longer passes the policy.
const WEBHOOK_REJECTED: &str = "rejected: stored URL violates the webhook policy";

pub fn dispatch_notify(cli: &Cli, cmd: &NotifyCmd) -> Result<(), ExitCode> {
    finish(cli, run(cmd))
}

fn run(cmd: &NotifyCmd) -> Result<CommandOutput, CliError> {
    let paths = OwnMeshPaths::discover()
        .map_err(|err| CliError::usage(format!("config path error: {err}")))?;
    let mut cfg =
        load_config(&paths).map_err(|err| CliError::usage(format!("config load error: {err}")))?;
    let (message, webhook) = match cmd {
        NotifyCmd::List => return Ok(list(&cfg)),
        NotifyCmd::Test => return test(&paths, &cfg),
        NotifyCmd::Add {
            kind,
            id,
            url,
            url_stdin,
            url_file,
        } => {
            let url = webhook_url_input(*kind, url.as_deref(), *url_stdin, url_file.as_deref())?;
            add(&mut cfg, *kind, id.as_deref(), url.as_deref())?
        }
        NotifyCmd::Pause => {
            cfg.notify.paused = true;
            ("notifications paused".to_owned(), None)
        }
        NotifyCmd::Resume => {
            cfg.notify.paused = false;
            ("notifications resumed".to_owned(), None)
        }
        NotifyCmd::Remove { id } => (remove(&paths, &mut cfg, id)?, None),
    };
    commit(
        &cfg,
        webhook,
        || secret_store(&paths).map(Box::new),
        || {
            save_config(&paths, &cfg).map_err(|err| {
                CliError::exit(ExitCode::Internal, format!("config save failed: {err}"))
            })
        },
    )?;
    Ok(CommandOutput::new(
        json!({ "message": message, "notify": settings_json(&cfg), "restart_required": true }),
        format!("{message}\nhint: {RESTART_HINT}"),
    ))
}

/// Validate `cfg`, then store any new webhook URL, then `persist` the config.
///
/// The keychain is opened and written only after validation passes, and a
/// failed `persist` restores the previous keychain contents.
fn commit<S>(
    cfg: &OwnMeshConfig,
    webhook: Option<PendingWebhook>,
    open_store: impl FnOnce() -> Result<S, CliError>,
    persist: impl FnOnce() -> Result<(), CliError>,
) -> Result<(), CliError>
where
    S: Deref,
    S::Target: SecretStore + Sized,
{
    cfg.validate()
        .map_err(|err| CliError::usage(format!("config invalid: {err}")))?;
    match webhook {
        None => persist(),
        Some(hook) => store_then_persist(&*open_store()?, hook, persist),
    }
}

fn secret_store(paths: &OwnMeshPaths) -> Result<impl SecretStore, CliError> {
    open_secret_store(paths)
        .map_err(|err| CliError::exit(ExitCode::Internal, format!("keychain error: {err}")))
}

/// Upper bound for a webhook URL read from stdin or a file.
const MAX_WEBHOOK_URL_INPUT: u64 = 8 * 1024;

/// The webhook URL from `--url-stdin`, `--url-file`, the deprecated `--url`,
/// or a hidden TTY prompt (#404 P0-1). For other kinds this only reports that
/// a URL was supplied, so [`add`] can reject it without reading any input.
fn webhook_url_input(
    kind: NotifyKindArg,
    url: Option<&str>,
    url_stdin: bool,
    url_file: Option<&std::path::Path>,
) -> Result<Option<String>, CliError> {
    let supplied = url.is_some() || url_stdin || url_file.is_some();
    if kind != NotifyKindArg::Webhook {
        return Ok(supplied.then(String::new));
    }
    let raw = match (url, url_file) {
        (Some(url), _) => {
            eprintln!(
                "warning: --url is deprecated; the URL can leak through shell history and \
                 process listings. Use --url-stdin or --url-file instead."
            );
            url.to_owned()
        }
        (None, Some(path)) => read_url(std::fs::File::open(path).map_err(|err| {
            CliError::usage(format!("cannot read --url-file {}: {err}", path.display()))
        })?)?,
        (None, None) if url_stdin => read_url(std::io::stdin().lock())?,
        (None, None) if std::io::stdin().is_terminal() => {
            rpassword::prompt_password("Webhook URL (input hidden): ")
                .map_err(|err| CliError::usage(format!("cannot read webhook URL: {err}")))?
        }
        (None, None) => return Ok(None),
    };
    Ok(Some(raw.trim().to_owned()))
}

fn read_url(reader: impl std::io::Read) -> Result<String, CliError> {
    let mut raw = String::new();
    std::io::Read::take(reader, MAX_WEBHOOK_URL_INPUT + 1)
        .read_to_string(&mut raw)
        .map_err(|err| CliError::usage(format!("cannot read webhook URL: {err}")))?;
    if raw.len() as u64 > MAX_WEBHOOK_URL_INPUT {
        return Err(CliError::usage("webhook URL input is too large"));
    }
    Ok(raw)
}

/// Record a target in `cfg`; a webhook URL is returned for [`commit`] to store.
fn add(
    cfg: &mut OwnMeshConfig,
    kind: NotifyKindArg,
    id: Option<&str>,
    url: Option<&str>,
) -> Result<(String, Option<PendingWebhook>), CliError> {
    let target_kind = match kind {
        NotifyKindArg::Desktop => {
            if url.is_some() || id.is_some() {
                return Err(CliError::usage("desktop takes no --id or --url"));
            }
            cfg.notify.enabled = true;
            cfg.notify.desktop = true;
            return Ok(("desktop notifications enabled".to_owned(), None));
        }
        NotifyKindArg::Webhook => NotifyTargetKind::Webhook,
        NotifyKindArg::Webpush => NotifyTargetKind::Webpush,
    };
    let id = id.unwrap_or(target_kind.as_str()).to_owned();
    if !valid_notify_target_id(&id) {
        return Err(CliError::usage(format!(
            "invalid target id `{id}` (use [a-z0-9_-], 1-32 chars; `{RESERVED_NOTIFY_TARGET_ID}` is reserved)"
        )));
    }
    if cfg.notify.targets.iter().any(|target| target.id == id) {
        return Err(CliError::new(
            "OWNMESH_E_CONFLICT",
            format!("notification target `{id}` already exists"),
            ExitCode::Conflict,
        )
        .hint(format!("remove it first with `ownmesh notify remove {id}`")));
    }
    let webhook = match (target_kind, url) {
        (NotifyTargetKind::Webhook, Some(url)) => Some(PendingWebhook {
            id: id.clone(),
            url: validate_webhook_url(url)?,
        }),
        (NotifyTargetKind::Webhook, None) => {
            return Err(CliError::usage(
                "webhook targets need --url-stdin, --url-file <PATH>, or an interactive terminal",
            ));
        }
        (NotifyTargetKind::Webpush, Some(_)) => {
            return Err(CliError::usage(
                "webpush takes no --url; subscribe from a browser on the control plane",
            ));
        }
        (NotifyTargetKind::Webpush, None) => None,
    };
    cfg.notify.enabled = true;
    cfg.notify.targets.push(NotifyTargetConfig {
        id: id.clone(),
        kind: target_kind,
        secret_ref: webhook
            .as_ref()
            .map(|_| NotifyTargetConfig::secret_ref_for(&id)),
    });
    let message = format!(
        "{} target `{id}` recorded (ownmeshd delivers desktop notifications only in this build; `ownmesh notify test` can exercise webhooks)",
        target_kind.as_str()
    );
    Ok((message, webhook))
}

fn remove(paths: &OwnMeshPaths, cfg: &mut OwnMeshConfig, id: &str) -> Result<String, CliError> {
    if id == RESERVED_NOTIFY_TARGET_ID {
        cfg.notify.desktop = false;
        return Ok("desktop notifications disabled".to_owned());
    }
    let index = cfg
        .notify
        .targets
        .iter()
        .position(|target| target.id == id)
        .ok_or_else(|| CliError::usage(format!("no notification target `{id}`")))?;
    let target = cfg.notify.targets.remove(index);
    if target.kind == NotifyTargetKind::Webhook {
        let store = secret_store(paths)?;
        let mut hooks = load_webhooks(&store)?;
        if hooks.remove(id).is_some() {
            save_webhooks(&store, &hooks)?;
        }
    }
    Ok(format!("target `{id}` removed"))
}

fn status_text(status: &NotifyStatus) -> String {
    match status {
        NotifyStatus::Available { backend } => format!("available ({backend})"),
        NotifyStatus::Unavailable { reason } => format!("unavailable: {reason}"),
    }
}

fn settings_json(cfg: &OwnMeshConfig) -> Value {
    json!({
        "enabled": cfg.notify.enabled,
        "desktop": cfg.notify.desktop,
        "paused": cfg.notify.paused,
        "targets": cfg.notify.targets.iter().map(|t| json!({
            "id": t.id,
            "kind": t.kind.as_str(),
            "secret_ref": t.secret_ref,
        })).collect::<Vec<_>>(),
    })
}

fn list(cfg: &OwnMeshConfig) -> CommandOutput {
    let backend = select_backend().status();
    let style = Style::detect();
    let on_off = |value: bool| if value { "on" } else { "off" };
    let mut human = Card::new("Notifications")
        .field("enabled", on_off(cfg.notify.enabled))
        .field("desktop", on_off(cfg.notify.desktop))
        .field("paused", if cfg.notify.paused { "yes" } else { "no" })
        .field("desktop backend", status_text(&backend))
        .render(style);
    if !cfg.notify.targets.is_empty() {
        let mut table = Table::new(&["ID", "KIND", "SECRET"]);
        for target in &cfg.notify.targets {
            table.row(&[
                target.id.as_str(),
                target.kind.as_str(),
                target.secret_ref.as_deref().unwrap_or("-"),
            ]);
        }
        human.push_str("\n\n");
        human.push_str(&table.render(style));
    }
    let mut json = json!({ "notify": settings_json(cfg) });
    json["desktop_backend"] = json!(status_text(&backend));
    CommandOutput::new(json, human)
}

fn test(paths: &OwnMeshPaths, cfg: &OwnMeshConfig) -> Result<CommandOutput, CliError> {
    if !cfg.notify.enabled || cfg.notify.paused {
        return Err(CliError::usage("notifications are disabled or paused")
            .hint("enable a channel with `ownmesh notify add desktop` (or `notify resume`)"));
    }
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|err| CliError::exit(ExitCode::Internal, err.to_string()))?;
    let mut results: Vec<(String, String)> = Vec::new();
    if cfg.notify.desktop {
        let outcome = runtime.block_on(async {
            let backend = select_backend();
            let content = NotificationContent {
                tag: "ownmesh-test".into(),
                title: "OwnMesh test notification".into(),
                body: "Approval requests will appear like this.".into(),
                click_url: None,
            };
            backend
                .show(&content)
                .await
                .map(|_| ())
                .map_err(|err| err.to_string())
        });
        results.push((
            "desktop".into(),
            outcome.map_or_else(|e| e, |()| "sent".into()),
        ));
    }
    let webhooks: Vec<&NotifyTargetConfig> = cfg
        .notify
        .targets
        .iter()
        .filter(|t| t.kind == NotifyTargetKind::Webhook)
        .collect();
    if !webhooks.is_empty() {
        let store = secret_store(paths)?;
        let hooks = load_webhooks(&store)?;
        let client = BoundedHttpClient::new(Duration::from_secs(10))
            .map_err(|err| CliError::exit(ExitCode::Internal, err.to_string()))?;
        for target in webhooks {
            let outcome = match hooks.get(&target.id) {
                None => "missing keychain entry".to_owned(),
                Some(url) => runtime.block_on(post_test(&client, url)),
            };
            results.push((target.id.clone(), outcome));
        }
    }
    let mut table = Table::new(&["CHANNEL", "RESULT"]);
    for (channel, outcome) in &results {
        table.row(&[channel, outcome]);
    }
    let json = json!({ "results": results.iter().map(|(c, r)| json!({ "channel": c, "result": r })).collect::<Vec<_>>() });
    Ok(CommandOutput::new(json, table.render(Style::detect())))
}

/// POST a generic test event. The URL is a secret and never appears in output.
///
/// The stored URL is re-validated first: the keychain entry may have been
/// written by an older build or edited outside `ownmesh notify add`.
async fn post_test(client: &BoundedHttpClient, url: &str) -> String {
    let Ok(url) = validate_webhook_url(url) else {
        return WEBHOOK_REJECTED.to_owned();
    };
    let body = json!({ "schema_version": 1, "type": "ownmesh.notify.test" });
    match client.client().post(url).json(&body).send().await {
        Ok(response) => {
            let status = response.status();
            let _ = read_bounded(response, 4096).await;
            format!("HTTP {}", status.as_u16())
        }
        Err(err) if err.is_timeout() => "timed out".into(),
        Err(_) => "request failed".into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ownmesh_config::MAX_NOTIFY_TARGETS;
    use ownmesh_identity::{MemorySecretStore, SecretPurpose};

    #[test]
    fn add_and_remove_keep_secrets_out_of_config() {
        let dir = tempfile::tempdir().unwrap();
        let paths = OwnMeshPaths::for_base(dir.path());
        paths.ensure_layout().unwrap();
        let mut cfg = OwnMeshConfig::default();
        add(&mut cfg, NotifyKindArg::Desktop, None, None).unwrap();
        assert!(cfg.notify.enabled && cfg.notify.desktop);
        add(&mut cfg, NotifyKindArg::Webpush, Some("phone"), None).unwrap();
        assert!(add(&mut cfg, NotifyKindArg::Webpush, Some("phone"), None).is_err());
        assert!(add(&mut cfg, NotifyKindArg::Webhook, Some("ops"), None).is_err());
        cfg.validate().unwrap();
        let text = toml::to_string(&cfg).unwrap();
        assert!(!text.contains("https://"), "{text}");
        remove(&paths, &mut cfg, "phone").unwrap();
        remove(&paths, &mut cfg, "desktop").unwrap();
        assert!(cfg.notify.targets.is_empty() && !cfg.notify.desktop);
    }

    const HOOK: &str = "https://hooks.example.test/T0/B1/secret";

    fn stored(store: &MemorySecretStore) -> bool {
        store
            .load(SecretPurpose::NotifyWebhookTargets)
            .unwrap()
            .is_some()
    }

    /// `run`'s add path with an in-memory keychain and a recorded save.
    fn add_and_commit(
        cfg: &mut OwnMeshConfig,
        store: &MemorySecretStore,
        id: &str,
    ) -> Result<(), CliError> {
        let (_, webhook) = add(cfg, NotifyKindArg::Webhook, Some(id), Some(HOOK))?;
        commit(cfg, webhook, || Ok(store), || Ok(()))
    }

    #[test]
    fn reserved_desktop_id_is_rejected_before_the_keychain() {
        let store = MemorySecretStore::default();
        for id in ["desktop", "Desktop", "DESKTOP"] {
            let mut cfg = OwnMeshConfig::default();
            let err = add_and_commit(&mut cfg, &store, id).unwrap_err();
            assert_eq!(err.exit_code(), ExitCode::UsageConfig, "{id}");
            assert!(cfg.notify.targets.is_empty(), "{id}");
        }
        assert!(!stored(&store));
        let mut cfg = OwnMeshConfig::default();
        let pushed = add(&mut cfg, NotifyKindArg::Webpush, Some("desktop"), None);
        assert!(pushed.is_err());
    }

    #[test]
    fn target_cap_is_enforced_before_the_keychain() {
        let store = MemorySecretStore::default();
        let mut cfg = OwnMeshConfig::default();
        for n in 0..MAX_NOTIFY_TARGETS {
            add(
                &mut cfg,
                NotifyKindArg::Webpush,
                Some(&format!("p{n}")),
                None,
            )
            .unwrap();
        }
        let err = add_and_commit(&mut cfg, &store, "ops").unwrap_err();
        assert_eq!(err.exit_code(), ExitCode::UsageConfig);
        assert!(!stored(&store), "rejected add must not write the keychain");

        let mut cfg = OwnMeshConfig::default();
        add_and_commit(&mut cfg, &store, "ops").unwrap();
        assert_eq!(load_webhooks(&store).unwrap()["ops"], HOOK);
    }

    #[test]
    fn failed_config_save_leaves_no_orphaned_webhook() {
        let store = MemorySecretStore::default();
        let mut cfg = OwnMeshConfig::default();
        let (_, webhook) = add(&mut cfg, NotifyKindArg::Webhook, Some("ops"), Some(HOOK)).unwrap();
        let failed = commit(
            &cfg,
            webhook,
            || Ok(&store),
            || Err(CliError::exit(ExitCode::Internal, "config save failed")),
        );
        assert!(failed.is_err());
        assert!(!stored(&store));
    }

    /// #404 P0-1: the URL comes from a file or stdin, trimmed and bounded;
    /// other kinds never read input and still reject a supplied URL.
    #[test]
    fn webhook_url_is_read_from_a_file_and_rejected_for_other_kinds() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("hook");
        std::fs::write(&file, format!("{HOOK}\n")).unwrap();
        let url = webhook_url_input(NotifyKindArg::Webhook, None, false, Some(&file)).unwrap();
        assert_eq!(url.as_deref(), Some(HOOK));
        std::fs::write(&file, "x".repeat(9 * 1024)).unwrap();
        assert!(webhook_url_input(NotifyKindArg::Webhook, None, false, Some(&file)).is_err());
        let desktop = webhook_url_input(NotifyKindArg::Desktop, None, true, None).unwrap();
        assert!(add(
            &mut OwnMeshConfig::default(),
            NotifyKindArg::Desktop,
            None,
            desktop.as_deref()
        )
        .is_err());
        let parsed = <Cli as clap::Parser>::try_parse_from([
            "ownmesh",
            "notify",
            "add",
            "webhook",
            "--url-stdin",
            "--url-file",
            "x",
        ]);
        assert!(parsed.is_err(), "url sources are mutually exclusive");
    }

    #[test]
    fn post_test_revalidates_the_stored_url() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let client = BoundedHttpClient::new(Duration::from_secs(1)).unwrap();
        for tampered in [
            "http://hooks.example.test/x",
            "https://10.0.0.1/x",
            "https://169.254.169.254/latest/meta-data",
            "https://[::1]/x",
            "https://localhost/x",
            "https://user:pw@hooks.example.test/x",
        ] {
            let outcome = runtime.block_on(post_test(&client, tampered));
            assert_eq!(outcome, WEBHOOK_REJECTED, "{tampered}");
        }
    }
}
