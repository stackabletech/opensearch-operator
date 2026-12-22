# Changelog

All notable changes to this project will be documented in this file.

## [Unreleased]

### Added

- Add the `config.containerdebug` field to roles and role groups ([#211]).
- Add `status.observedGeneration` to the status of the OpenSearchCluster. It is the
  `metadata.generation` which was last reconciled successfully. If it is lower than the current
  one, then the current spec is not applied ([#216]).
- Add `status.reconciledByOperatorVersion` to the status of the OpenSearchCluster. It is the version of
  the operator which last reconciled the cluster successfully, so it shows whether the cluster
  was reconciled after an operator upgrade ([#216]).

### Changed

- Bump `stackable-operator` to 0.124.0 ([#212]).
- All containers the operator creates now set `allowPrivilegeEscalation: false` and drop all
  capabilities, so product Pods meet the `restricted` Pod Security Standard ([#212]).

### Fixed

- Fresh clusters created with `clusterOperation.reconciliationPaused` set to `true` no longer put
  the operator into an endless reconciliation loop ([#212]).
- The OpenSearch container now reports the exit status of the OpenSearch process. Previously the
  status was discarded and the container always exited `0`, so a crashed OpenSearch was reported to
  Kubernetes as a clean exit. A container terminated by `SIGTERM` on Pod deletion now reports `143`,
  which `kubectl` shows as `Reason: Error` ([#212]).
- An `OpenSearchCluster` with a non-ASCII `spec.image.productVersion` or custom image tag no longer
  crashes the operator. Resolving the product image panicked when it truncated the version label
  at a byte inside a multi-byte character, which put the operator into `CrashLoopBackOff` and
  stopped the reconciliation of every OpenSearch cluster until the object was deleted. The object
  is now rejected with a reconciliation error ([#212]).
- Update the conditions of the OpenSearchCluster if the reconciliation failed. Before, they kept
  showing the state of the last successful reconciliation, e.g. `Available=True` or
  `ReconciliationPaused=True`. The error itself is not part of the status, it is only published
  as an Event ([#216]).

[#211]: https://github.com/stackabletech/opensearch-operator/pull/211
[#212]: https://github.com/stackabletech/opensearch-operator/pull/212
[#216]: https://github.com/stackabletech/opensearch-operator/pull/216

## [26.7.1] - 2026-12-16

This release only contains dependency updates.

## [26.11.0] - 2026-11-20

## [26.11.0-rc1] - 2026-11-19

### Added

- Support floating tags for product images via the new `spec.image.stackableVersionPolicy` field
  ([#186]).
- Add support for OpenSearch 3.8.0, deprecate 3.6.0 and remove support for 3.4.0 ([#189]).
- Add `/ready` endpoint to the operator Deployment, which reports the CRD installation status ([#190]).
- The logs of the `containerdebug` process are now collected by the Vector agent and forwarded to
  the Vector aggregator. The operator enables the file logs of containerdebug for this, with an
  hourly rotation that keeps at most two files ([#205]).

### Changed

- Bump stackable-operator to 0.121.0 ([#166], [#171], [#186], [#190], [#198]).
- BREAKING: `spec.image.stackableVersion` must now be a full, valid semver version, e.g. `26.7.1`.
  Abbreviated values such as `26.7` are no longer accepted ([#186]).
- BREAKING: `spec.image.pullPolicy` now defaults to `IfNotPresent` for non-floating tags instead of
  always defaulting to `Always` ([#186]).
- BREAKING: Remove the `app.kubernetes.io/version` label from the listener PVC templates of the
  StatefulSets (previously set to the product version). StatefulSets created by older operator
  versions cannot be updated in place: after the operator upgrade, delete each nodes StatefulSet
  so that the operator immediately recreates it with the new labels ([#171]).
- `envOverrides` names are now validated by the shared `EnvVarName` type rather than by
  operator-specific validation code ([#171]).
- All product containers now run with `securityContext.runAsNonRoot` set to `true` to improve security ([#172]).
- All pods now set `securityContext.seccompProfile.type` to `RuntimeDefault` ([#198]).
- The operator now early-exits the reconcile action when the cluster is marked for deletion ([#179]).
- Support Vector 0.58.0 ([#195], [#197], [#199]).
- Replace the unmaintained `serde_yaml` crate with `yaml_serde` ([#198]).
- The operator Deployment runs with a restricted security context and a read-only root filesystem, so it can be deployed into namespaces that enforce the `restricted` Pod Security Standard ([#201]).

### Removed

- Remove support for node certificates whose distinguished names lack domain components, i.e. the
  allowed node DN `CN=generated certificate for pod`. This entry was only required to make the
  transition from SDP 26.3 to 26.7 possible. Since SDP 26.7, the generated certificates contain the
  domain components, so the fallback is no longer needed in SDP 26.11 ([#202]).

### Fixed

- Fix a longstanding problem of including empty `categories`, `shortNames` and `additionalPrinterColumns` in the CRDs,
  which could cause problems with GitOps tools (e.g. ArgoCD) reporting a diff in the custom resources.
  See [our internal issue](https://github.com/stackabletech/hdfs-operator/issues/626) and [the fix](https://github.com/kube-rs/kube/pull/2042) for details ([#172]).
- The `containerdebug` process is started again. It was guarded with `command --search`, which is
  fish syntax and fails in bash, so the guard was always false and containerdebug never ran
  ([#205]).

[#166]: https://github.com/stackabletech/opensearch-operator/pull/166
[#171]: https://github.com/stackabletech/opensearch-operator/pull/171
[#172]: https://github.com/stackabletech/opensearch-operator/pull/172
[#179]: https://github.com/stackabletech/opensearch-operator/pull/179
[#186]: https://github.com/stackabletech/opensearch-operator/pull/186
[#189]: https://github.com/stackabletech/opensearch-operator/pull/189
[#190]: https://github.com/stackabletech/opensearch-operator/pull/190
[#195]: https://github.com/stackabletech/opensearch-operator/pull/195
[#197]: https://github.com/stackabletech/opensearch-operator/pull/197
[#198]: https://github.com/stackabletech/opensearch-operator/pull/198
[#199]: https://github.com/stackabletech/opensearch-operator/pull/199
[#201]: https://github.com/stackabletech/opensearch-operator/pull/201
[#202]: https://github.com/stackabletech/opensearch-operator/pull/202
[#205]: https://github.com/stackabletech/opensearch-operator/pull/205

## [26.7.0] - 2026-07-21

## [26.7.0-rc1] - 2026-07-16

### Added

- BREAKING: Add required CLI argument and env var to set the image repository used to construct final product image names: `IMAGE_REPOSITORY` (`--image-repository`), eg. `oci.example.org/my/namespace` ([#141]).
- Support hot-reloading of security configuration files ([#130]).
- Add support for OpenSearch 3.6.0 and deprecate 3.4.0 ([#148]).

### Changed

- Bump stackable-operator to 0.113.3 ([#158]).
- Document Helm deployed RBAC permissions and remove unnecessary permissions ([#129]).
- BREAKING: `configOverrides` now only accepts the known config file `opensearch.yml`.
  Previously, arbitrary file names were silently accepted and ignored ([#137]).
- Bump `stackable-operator` to 0.113.1 ([#137], [#144], [#147], [#149]).
- Move the framework code to operator-rs. This introduces no user-visible changes, except that the
  allowed length of role group names increases from 16 to 63 ([#147]).
- Replace the generic subject DN in the configuration setting `plugins.security.nodes_dn` with the
  FQDNs of the OpenSearch nodes ([#144]).
- test: Bump vector-aggregator to 0.55.0, replace /graphql call with gRPC call ([#146]).

[#129]: https://github.com/stackabletech/opensearch-operator/pull/129
[#130]: https://github.com/stackabletech/opensearch-operator/pull/130
[#137]: https://github.com/stackabletech/opensearch-operator/pull/137
[#141]: https://github.com/stackabletech/opensearch-operator/pull/141
[#144]: https://github.com/stackabletech/opensearch-operator/pull/144
[#146]: https://github.com/stackabletech/opensearch-operator/pull/146
[#147]: https://github.com/stackabletech/opensearch-operator/pull/147
[#148]: https://github.com/stackabletech/opensearch-operator/pull/148
[#149]: https://github.com/stackabletech/opensearch-operator/pull/149
[#158]: https://github.com/stackabletech/opensearch-operator/pull/158

## [26.3.0] - 2026-03-16

## [26.3.0-rc1] - 2026-03-16

### Added

- Add conversion webhook ([#114]).
- Allow the configuration of TLS for the HTTP and TRANSPORT ports with the operator ([#55]).
- Add the role group as a node attribute ([#63]).
- Allow adding entries to the OpenSearch keystore ([#76]).
- Support objectOverrides using `.spec.objectOverrides`.
  See [objectOverrides concepts page](https://docs.stackable.tech/home/nightly/concepts/overrides/#object-overrides) for details ([#93]).
- Enable the [restart-controller](https://docs.stackable.tech/home/nightly/commons-operator/restarter/), so that the Pods are automatically restarted on config changes ([#97]).
- Configure OpenSearch to publish the fully-qualified domain names of the nodes instead of the IP
  addresses, so that TLS certificates can be verified ([#100]).
- Add service discovery and exposition ([#94]):
  - Service to set up the cluster renamed to `<cluster-name>-seed-nodes`.
  - Discovery service named `<cluster-name>`, added.
    The discovery service is used to populate the discovery ConfigMap.
  - Discovery ConfigMap named `<cluster-name>`, added.
    The ConfigMap contains the keys `OPENSEARCH_HOSTNAME`, `OPENSEARCH_PORT`, `OPENSEARCH_PROTOCOL`
    and `OPENSEARCH_HOSTS`. Users should use this information to connect to the cluster.
  - Configuration parameter `spec.nodes.roleConfig.discoveryServiceListenerClass` added to set the
    ListenerClass for the discovery service.
  - Configuration parameter `spec.nodes.roleGroups.<role-group-name>.config.discoveryServiceExposed`
    added to expose a role-group via the discovery service.
- Add support for OpenSearch 3.4.0 ([#108]).
- Allow the configuration of the OpenSearch security plugin ([#117]).

### Changed

- Bump stackable-operator to 0.108.0, strum to 0.28, and snafu to 0.9 ([#120], [#122]).
- Gracefully shutdown all concurrent tasks by forwarding the SIGTERM signal ([#110]).
- Bump testing-tools to `0.3.0-stackable0.0.0-dev` ([#91]).

### Fixed

- Log file rollover fixed ([#107]).
- Fix "404 page not found" error for the initial object list ([#122]).

[#55]: https://github.com/stackabletech/opensearch-operator/pull/55
[#63]: https://github.com/stackabletech/opensearch-operator/pull/63
[#76]: https://github.com/stackabletech/opensearch-operator/pull/76
[#91]: https://github.com/stackabletech/opensearch-operator/pull/91
[#93]: https://github.com/stackabletech/opensearch-operator/pull/93
[#94]: https://github.com/stackabletech/opensearch-operator/pull/94
[#97]: https://github.com/stackabletech/opensearch-operator/pull/97
[#100]: https://github.com/stackabletech/opensearch-operator/pull/100
[#107]: https://github.com/stackabletech/opensearch-operator/pull/107
[#108]: https://github.com/stackabletech/opensearch-operator/pull/108
[#110]: https://github.com/stackabletech/opensearch-operator/pull/110
[#114]: https://github.com/stackabletech/opensearch-operator/pull/114
[#117]: https://github.com/stackabletech/opensearch-operator/pull/117
[#120]: https://github.com/stackabletech/opensearch-operator/pull/120
[#122]: https://github.com/stackabletech/opensearch-operator/pull/122

## [25.11.0] - 2025-11-07

## [25.11.0-rc1] - 2025-11-06

### Added

- Add end-of-support checker which can be controlled with environment variables and CLI arguments ([#38]).
  - `EOS_CHECK_MODE` (`--eos-check-mode`) to set the EoS check mode. Currently, only "offline" is supported.
  - `EOS_INTERVAL` (`--eos-interval`) to set the interval in which the operator checks if it is EoS.
  - `EOS_DISABLED` (`--eos-disabled`) to disable the EoS checker completely.
- Basic operator for OpenSearch 3.x with the following configuration options ([#10]):
  - Cluster operations like `reconciliationPaused` and `stopped`
  - Image selection (defaults to the official OpenSearch image for now)
  - Overrides (CLI, config, environment variables, Pod)
  - Affinities
  - Graceful shutdown timeout
  - OpenSearch node roles
  - Resources (CPU, memory, storage)
  - PodDisruptionBudgets
  - Replicas
- Add Listener support ([#17]).
- Make the environment variables `OPENSEARCH_HOME` and `OPENSEARCH_PATH_CONF` overridable, so that
  images can be used which have a different directory structure than the Stackable image ([#18]).
- Add Prometheus labels and annotations to role-group services ([#26]).
- Helm: Allow Pod `priorityClassName` to be configured ([#34]).
- Support log configuration and log aggregation ([#40]).
- Ensure that the permissions of the configuration files are correct ([#47]).

### Changed

- Bump stackable-operator to `0.100.1` ([#58]).

[#10]: https://github.com/stackabletech/opensearch-operator/pull/10
[#17]: https://github.com/stackabletech/opensearch-operator/pull/17
[#18]: https://github.com/stackabletech/opensearch-operator/pull/18
[#26]: https://github.com/stackabletech/opensearch-operator/pull/26
[#34]: https://github.com/stackabletech/opensearch-operator/pull/34
[#38]: https://github.com/stackabletech/opensearch-operator/pull/38
[#40]: https://github.com/stackabletech/opensearch-operator/pull/40
[#47]: https://github.com/stackabletech/opensearch-operator/pull/47
[#58]: https://github.com/stackabletech/opensearch-operator/pull/58
