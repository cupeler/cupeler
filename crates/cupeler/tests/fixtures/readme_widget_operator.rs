use std::sync::Arc;

use cupeler_k8s_model::{Clock, SystemClock};
use cupeler_kube_runtime::{
    ControllerRunner, ControllerRunnerConfig, FinalizerEvent, LeaderConfig, ReconcileContext,
    ReconcileOutcome, RunnerError, StatusPatcher, run_finalizer, shutdown_signal,
};
use kube::api::Api;
use kube::{CustomResource, ResourceExt};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

#[derive(CustomResource, Clone, Debug, Default, Deserialize, Serialize, JsonSchema, PartialEq)]
#[kube(
    group = "example.org",
    version = "v1",
    kind = "Widget",
    namespaced,
    status = "WidgetStatus"
)]
pub struct WidgetSpec {
    #[serde(default)]
    pub ready: bool,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize, JsonSchema, PartialEq)]
pub struct WidgetStatus {
    #[serde(default)]
    pub phase: String,
}

pub async fn reconcile_widget(
    obj: Arc<Widget>,
    client: kube::Client,
    clock: &dyn Clock,
) -> Result<ReconcileOutcome, std::io::Error> {
    let ns = obj.namespace().filter(|ns| !ns.is_empty()).ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("Widget {} is missing metadata.namespace", obj.name_any()),
        )
    })?;
    let api: Api<Widget> = Api::namespaced(client, &ns);
    let status_api = api.clone();
    run_finalizer(
        &api,
        "example.org/widget-finalizer",
        obj,
        |event| async move {
            match event {
                FinalizerEvent::Apply(w) => {
                    let desired = WidgetStatus {
                        phase: if w.spec.ready {
                            "Ready".into()
                        } else {
                            "Pending".into()
                        },
                    };
                    StatusPatcher::new(clock)
                        .replace_if_changed(&status_api, &w, &desired)
                        .await
                        .map_err(std::io::Error::other)?;
                    Ok::<_, std::io::Error>(ReconcileOutcome::AwaitChange)
                }
                FinalizerEvent::Cleanup(_) => Ok(ReconcileOutcome::AwaitChange),
            }
        },
    )
    .await
    .map_err(std::io::Error::other)
}

pub async fn run_operator(client: kube::Client) -> Result<(), RunnerError> {
    let config = ControllerRunnerConfig {
        leader: LeaderConfig::new("widget-controller-leader", "default"),
        metrics_prefix: "widget".into(),
        ..ControllerRunnerConfig::default()
    };
    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    ControllerRunner::new(config)
        .run(
            client,
            clock,
            |obj: Arc<Widget>, ctx: ReconcileContext<Arc<dyn Clock>>| async move {
                reconcile_widget(obj, ctx.client, ctx.state.as_ref()).await
            },
            shutdown_signal(),
        )
        .await
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use cupeler_k8s_model::{
        GvrSelector, InMemoryApiServer, KubeHarness, ManualClock, ObjectKey, ResourceRegistry,
    };
    use serde_json::json;

    use super::*;

    #[test]
    fn reconciles_widget_offline() {
        let gvr = GvrSelector::new("example.org", "v1", "widgets");
        let mut registry = ResourceRegistry::with_default_builtins();
        registry.register_crd(gvr.clone(), "Widget", true, true, BTreeMap::new());

        let mut server = InMemoryApiServer::new(registry);
        let default_key = ObjectKey::namespaced(gvr.clone(), "default", "w1");
        let team_key = ObjectKey::namespaced(gvr, "team-a", "w1");
        server.seed_object(default_key.clone(), json!({ "spec": { "ready": false } }));
        server.seed_object(team_key.clone(), json!({ "spec": { "ready": true } }));

        let clock = ManualClock::new(1_700_000_000);
        let mut harness = KubeHarness::new("default");

        // First pass adds the finalizer; second pass applies status in each object's namespace.
        for ns in ["default", "team-a"] {
            for _ in 0..2 {
                harness
                    .run_atomic(&mut server, &clock, &(), async |client, clk, ()| {
                        let obj = Api::<Widget>::namespaced(client.clone(), ns)
                            .get("w1")
                            .await
                            .expect("get widget");
                        reconcile_widget(Arc::new(obj), client, clk)
                            .await
                            .expect("reconcile widget");
                    })
                    .expect("offline reconcile");
            }
        }

        assert_eq!(
            server.get_object(&default_key).expect("default widget")["status"]["phase"],
            json!("Pending")
        );
        assert_eq!(
            server.get_object(&team_key).expect("team-a widget")["status"]["phase"],
            json!("Ready")
        );
    }
}
