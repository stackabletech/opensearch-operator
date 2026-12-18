//! The update status step in the OpenSearchCluster controller

use snafu::{ResultExt, Snafu};
use stackable_operator::{
    client::Client,
    k8s_openapi::api::apps::v1::StatefulSet,
    kube::core::DeserializeGuard,
    status::condition::{
        compute_conditions, operations::ClusterOperationsConditionBuilder,
        statefulset::StatefulSetConditionBuilder,
    },
    v2::cluster_status,
};
use strum::{EnumDiscriminants, IntoStaticStr};

use super::{Applied, ContextNames, KubernetesResources};
use crate::{
    built_info,
    crd::v1alpha1::{self, OpenSearchClusterStatus},
};

#[derive(Snafu, Debug, EnumDiscriminants)]
#[strum_discriminants(derive(IntoStaticStr))]
pub enum Error {
    #[snafu(display("failed to create cluster resources"))]
    CreateClusterResources {
        source: stackable_operator::cluster_resources::Error,
    },

    #[snafu(display("failed to delete orphaned resources"))]
    DeleteOrphanedResources {
        source: stackable_operator::cluster_resources::Error,
    },

    #[snafu(display("failed to update status"))]
    UpdateStatus {
        // boxed because otherwise Clippy warns about a large enum variant
        #[snafu(source(from(stackable_operator::client::Error, Box::new)))]
        source: Box<stackable_operator::client::Error>,
    },
}

type Result<T, E = Error> = std::result::Result<T, E>;

/// Patches the conditions in the status of the [`v1alpha1::OpenSearchCluster`] after a
/// reconciliation failed.
///
/// All other status fields are not part of the patch and keep their values. There are no applied
/// resources, so the deployed StatefulSets are listed instead.
///
/// `observedGeneration` is not changed, so that a value lower than `metadata.generation` shows
/// that the current spec is not applied.
///
/// The error is not part of the status. The controller publishes it as a Kubernetes Event.
///
/// `cluster` may be invalid, i.e. it could not be deserialized. The status is updated in this case
/// as well.
pub async fn update_status_after_error(
    client: &Client,
    names: &ContextNames,
    cluster: &DeserializeGuard<v1alpha1::OpenSearchCluster>,
) {
    let stateful_sets = cluster_status::list_deployed_workloads::<StatefulSet>(
        client,
        &names.product_name,
        &names.operator_name,
        &names.controller_name,
        cluster,
    )
    .await;
    let stateful_set_condition_builder =
        StatefulSetConditionBuilder::from_stateful_sets(stateful_sets);

    cluster_status::update_status_after_error(
        client,
        &cluster.0,
        |cluster| &cluster.spec.cluster_operation,
        &[&stateful_set_condition_builder],
    )
    .await;
}

/// Updates the status of the [`v1alpha1::OpenSearchCluster`] according to the given applied
/// resources
///
/// The status is only patched if it changed, so that the operator does not trigger its own watch.
pub async fn update_status(
    client: &Client,
    names: &ContextNames,
    cluster: &v1alpha1::OpenSearchCluster,
    applied_resources: KubernetesResources<Applied>,
) -> Result<()> {
    let status = build_status(cluster, applied_resources.stateful_sets);

    if cluster.status.as_ref() != Some(&status) {
        client
            .apply_patch_status(&format!("{}", names.operator_name), cluster, &status)
            .await
            .context(UpdateStatusSnafu)?;
    }

    Ok(())
}

fn build_status(
    cluster: &v1alpha1::OpenSearchCluster,
    stateful_sets: Vec<StatefulSet>,
) -> OpenSearchClusterStatus {
    // OpenSearch consists only of StatefulSets.
    let stateful_set_condition_builder =
        StatefulSetConditionBuilder::from_stateful_sets(Some(stateful_sets));

    let cluster_operation_cond_builder =
        ClusterOperationsConditionBuilder::new(&cluster.spec.cluster_operation);

    // A paused reconciliation succeeds without applying the spec, so the operator version which
    // applied it keeps its value.
    let reconciled_by_operator_version = if cluster.spec.cluster_operation.reconciliation_paused {
        cluster
            .status
            .as_ref()
            .and_then(|status| status.reconciled_by_operator_version.clone())
    } else {
        Some(built_info::PKG_VERSION.to_owned())
    };

    OpenSearchClusterStatus {
        conditions: compute_conditions(
            cluster,
            &[
                &stateful_set_condition_builder,
                &cluster_operation_cond_builder,
            ],
        ),
        discovery_hash: None,
        observed_generation: cluster.metadata.generation,
        reconciled_by_operator_version,
    }
}

#[cfg(test)]
mod tests {
    use stackable_operator::{
        k8s_openapi::api::apps::v1::{StatefulSetSpec, StatefulSetStatus},
        status::condition::{ClusterCondition, ClusterConditionStatus, ClusterConditionType},
    };

    use super::*;

    /// A cluster at the given generation, as it is before its first reconciliation.
    fn cluster(generation: i64) -> v1alpha1::OpenSearchCluster {
        let mut cluster: v1alpha1::OpenSearchCluster = serde_json::from_value(serde_json::json!({
            "apiVersion": "opensearch.stackable.tech/v1alpha1",
            "kind": "OpenSearchCluster",
            "metadata": {
                "name": "opensearch"
            },
            "spec": {
                "image": {
                    "productVersion": "3.8.0"
                },
                "nodes": {
                    "roleGroups": {
                        "default": {
                            "replicas": 1
                        }
                    }
                }
            }
        }))
        .expect("the test cluster should be valid");
        cluster.metadata.generation = Some(generation);
        cluster
    }

    fn stateful_set(replicas: i32, available_replicas: i32) -> StatefulSet {
        StatefulSet {
            spec: Some(StatefulSetSpec {
                replicas: Some(replicas),
                ..StatefulSetSpec::default()
            }),
            status: Some(StatefulSetStatus {
                available_replicas: Some(available_replicas),
                ..StatefulSetStatus::default()
            }),
            ..StatefulSet::default()
        }
    }

    fn condition(
        conditions: &[ClusterCondition],
        type_: ClusterConditionType,
    ) -> &ClusterCondition {
        conditions
            .iter()
            .find(|condition| condition.type_ == type_)
            .expect("the condition should be set")
    }

    #[test]
    fn successful_reconciliation_sets_the_observed_generation_and_the_operator_version() {
        let status = build_status(&cluster(2), vec![stateful_set(1, 1)]);

        assert_eq!(Some(2), status.observed_generation);
        assert_eq!(
            Some(built_info::PKG_VERSION),
            status.reconciled_by_operator_version.as_deref()
        );
        assert_eq!(
            ClusterConditionStatus::True,
            condition(&status.conditions, ClusterConditionType::Available).status
        );
    }

    #[test]
    fn paused_reconciliation_keeps_the_operator_version() {
        let mut cluster = cluster(1);
        cluster.status = Some(OpenSearchClusterStatus {
            reconciled_by_operator_version: Some("previous-version".to_owned()),
            ..OpenSearchClusterStatus::default()
        });
        cluster.metadata.generation = Some(2);
        cluster.spec.cluster_operation.reconciliation_paused = true;

        let status = build_status(&cluster, vec![stateful_set(1, 1)]);

        assert_eq!(Some(2), status.observed_generation);
        assert_eq!(
            Some("previous-version"),
            status.reconciled_by_operator_version.as_deref()
        );
    }

    #[test]
    fn status_is_unchanged_if_nothing_changed() {
        let mut cluster = cluster(1);
        cluster.status = Some(build_status(&cluster, vec![stateful_set(1, 1)]));

        let status = build_status(&cluster, vec![stateful_set(1, 1)]);

        assert_eq!(cluster.status, Some(status));
    }

    #[test]
    fn cluster_without_stateful_sets_is_not_available() {
        let status = build_status(&cluster(1), vec![]);

        assert_eq!(
            ClusterConditionStatus::False,
            condition(&status.conditions, ClusterConditionType::Available).status
        );
    }
}
