//! `ownmesh notify`: local approval-notification settings (privacy default off).
//!
//! Settings live in `[notify]` of `config.toml`. Webhook endpoints are
//! credentials (many embed a token in the path), so their URLs go to the OS
//! keychain and the config records only `secret_ref = "keyring:notify/<id>"`.
//! The daemon reads `[notify]` at start; changes apply after a restart.
//! Only desktop notifications are delivered by `ownmeshd` in this build;
//! webhook/webpush targets are recorded, and `notify test` can POST a test
//! event to a webhook from the CLI.

use crate::auth::open_secret_store;
use crate::cli::{Cli, NotifyCmd, NotifyKindArg};
use crate::output::{finish, Card, CliError, CommandOutput, Style, Table};
use ownmesh_client::{read_bounded, BoundedHttpClient};
use ownmesh_config::{
    load_config, save_config, valid_notify_target_id, NotifyTargetConfig, NotifyTargetKind,
    OwnMeshConfig, OwnMeshPaths,
};
use ownmesh_domain::ExitCode;
use ownmesh_identity::{SecretBytes, SecretPurpose, SecretStore};
use ownmesh_notify::{select_backend, NotificationContent, NotifyStatus};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::time::Duration;

const RESTART_HINT: &str = "restart the daemon to apply: `ownmesh service restart`";
const MAX_WEBHOOK_URL_BYTES: usize = 2048;

pub fn dispatch_notify(cli: &Cli, cmd: &NotifyCmd) -> Result<(), ExitCode> {
    finish(cli, run(cmd))
}

fn run(cmd: &NotifyCmd) -> Result<CommandOutput, CliError> {
    let paths = OwnMeshPaths::discover()
        .map_err(|err| CliError::usage(format!("config path error: {err}")))?;
    let mut cfg =
        load_config(&paths).map_err(|err| CliError::usage(format!("config load error: {err}")))?;
    let message = match cmd {
        NotifyCmd::List => return Ok(list(&cfg)),
        NotifyCmd::Test => return test(&paths, &cfg),
        NotifyCmd::Add { kind, id, url } => {
            add(&paths, &mut cfg, *kind, id.as_deref(), url.as_deref())?
        }
        NotifyCmd::Pause => {
            cfg.notify.paused = true;
            "notifications paused".to_owned()
        }
        NotifyCmd::Resume => {
            cfg.notify.paused = false;
            "notifications resumed".to_owned()
        }
        NotifyCmd::Remove { id } => remove(&paths, &mut cfg, id)?,
    };
    cfg.validate()
        .map_err(|err| CliError::usage(format!("config invalid: {err}")))?;
    save_config(&paths, &cfg)
        .map_err(|err| CliError::exit(ExitCode::Internal, format!("config save failed: {err}")))?;
    Ok(CommandOutput::new(
        json!({ "message": message, "notify": settings_json(&cfg), "restart_required": true }),
        format!("{message}\nhint: {RESTART_HINT}"),
    ))
}

/// Validate a webhook endpoint: `https://` with a host, no userinfo,
/// fragment, whitespace, or control characters.
fn validate_webhook_url(raw: &str) -> Result<String, CliError> {
    let reject = |why: &str| CliError::usage(format!("invalid webhook URL: {why}"));
    if raw.is_empty() || raw.len() > MAX_WEBHOOK_URL_BYTES {
        return Err(reject("empty or too long"));
    }
    if raw.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(reject("contains whitespace or control characters"));
    }
    let url = url::Url::parse(raw).map_err(|_| reject("not a URL"))?;
    if url.scheme() != "https" || url.host_str().is_none_or(str::is_empty) {
        return Err(reject("must be https:// with a host"));
    }
    if !url.username().is_empty() || url.password().is_some() || url.fragment().is_some() {
        return Err(reject("must not carry userinfo or a fragment"));
    }
    Ok(url.into())
}

fn load_webhooks(store: &dyn SecretStore) -> Result<BTreeMap<String, String>, CliError> {
    let keychain = |err: &dyn std::fmt::Display| {
        CliError::exit(ExitCode::Internal, format!("keychain error: {err}"))
    };
    match store.load(SecretPurpose::NotifyWebhookTargets) {
        Ok(Some(bytes)) => serde_json::from_slice(bytes.expose()).map_err(|err| keychain(&err)),
        Ok(None) => Ok(BTreeMap::new()),
        Err(err) => Err(keychain(&err)),
    }
}

fn save_webhooks(
    store: &dyn SecretStore,
    hooks: &BTreeMap<String, String>,
) -> Result<(), CliError> {
    let raw = serde_json::to_vec(hooks)
        .map_err(|err| CliError::exit(ExitCode::Internal, err.to_string()))?;
    store
        .store(SecretPurpose::NotifyWebhookTargets, &SecretBytes::new(raw))
        .map_err(|err| CliError::exit(ExitCode::Internal, format!("keychain error: {err}")))
}

fn secret_store(paths: &OwnMeshPaths) -> Result<impl SecretStore, CliError> {
    open_secret_store(paths)
        .map_err(|err| CliError::exit(ExitCode::Internal, format!("keychain error: {err}")))
}

fn add(
    paths: &OwnMeshPaths,
    cfg: &mut OwnMeshConfig,
    kind: NotifyKindArg,
    id: Option<&str>,
    url: Option<&str>,
) -> Result<String, CliError> {
    let target_kind = match kind {
        NotifyKindArg::Desktop => {
            if url.is_some() || id.is_some() {
                return Err(CliError::usage("desktop takes no --id or --url"));
            }
            cfg.notify.enabled = true;
            cfg.notify.desktop = true;
            return Ok("desktop notifications enabled".to_owned());
        }
        NotifyKindArg::Webhook => NotifyTargetKind::Webhook,
        NotifyKindArg::Webpush => NotifyTargetKind::Webpush,
    };
    let id = id.unwrap_or(target_kind.as_str()).to_owned();
    if !valid_notify_target_id(&id) {
        return Err(CliError::usage(format!(
            "invalid target id `{id}` (use [a-z0-9_-], 1-32 chars)"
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
    let secret_ref = match (target_kind, url) {
        (NotifyTargetKind::Webhook, Some(url)) => {
            let url = validate_webhook_url(url)?;
            let store = secret_store(paths)?;
            let mut hooks = load_webhooks(&store)?;
            hooks.insert(id.clone(), url);
            save_webhooks(&store, &hooks)?;
            Some(NotifyTargetConfig::secret_ref_for(&id))
        }
        (NotifyTargetKind::Webhook, None) => {
            return Err(CliError::usage("webhook targets need --url https://..."));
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
        secret_ref,
    });
    Ok(format!(
        "{} target `{id}` recorded (ownmeshd delivers desktop notifications only in this build; `ownmesh notify test` can exercise webhooks)",
        target_kind.as_str()
    ))
}

fn remove(paths: &OwnMeshPaths, cfg: &mut OwnMeshConfig, id: &str) -> Result<String, CliError> {
    if id == "desktop" {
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
async fn post_test(client: &BoundedHttpClient, url: &str) -> String {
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

    #[test]
    fn webhook_urls_must_be_https_without_userinfo() {
        assert!(validate_webhook_url("https://hooks.example.test/T0/B1/secret").is_ok());
        for bad in [
            "http://hooks.example.test/x",
            "https://user:pw@hooks.example.test/x",
            "https://hooks.example.test/x#frag",
            "https://hooks.example.test/x y",
            "https://hooks.example.test/\r\nx",
            "ftp://hooks.example.test/",
            "",
        ] {
            assert!(validate_webhook_url(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn add_and_remove_keep_secrets_out_of_config() {
        let dir = tempfile::tempdir().unwrap();
        let paths = OwnMeshPaths::for_base(dir.path());
        paths.ensure_layout().unwrap();
        let mut cfg = OwnMeshConfig::default();
        add(&paths, &mut cfg, NotifyKindArg::Desktop, None, None).unwrap();
        assert!(cfg.notify.enabled && cfg.notify.desktop);
        add(
            &paths,
            &mut cfg,
            NotifyKindArg::Webpush,
            Some("phone"),
            None,
        )
        .unwrap();
        assert!(add(
            &paths,
            &mut cfg,
            NotifyKindArg::Webpush,
            Some("phone"),
            None
        )
        .is_err());
        assert!(add(&paths, &mut cfg, NotifyKindArg::Webhook, Some("ops"), None).is_err());
        cfg.validate().unwrap();
        let text = toml::to_string(&cfg).unwrap();
        assert!(!text.contains("https://"), "{text}");
        remove(&paths, &mut cfg, "phone").unwrap();
        remove(&paths, &mut cfg, "desktop").unwrap();
        assert!(cfg.notify.targets.is_empty() && !cfg.notify.desktop);
    }
}
