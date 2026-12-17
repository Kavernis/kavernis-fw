"""Plan, apply, audit, and recover complete network desired state."""

import difflib
import hashlib
import os
import tempfile
from collections.abc import Callable, Iterator, Mapping
from contextlib import contextmanager
from dataclasses import dataclass, field
from enum import StrEnum
from math import isfinite
from pathlib import Path

from kavernis.backends.dhcpv6_pd import (
    POLICY,
    RA_UNIT,
    PrefixDelegationBackend,
    PrefixDelegationPaths,
)
from kavernis.backends.network_links import (
    EthernetBinding,
    EthernetIdentity,
    bind_ethernet,
    recorded_identities,
    recorded_links,
    requires_binding,
)
from kavernis.backends.network_runtime import (
    DEFAULT_VERIFICATION_TIMEOUT,
    LinuxNetworkRuntimeInspector,
    NetworkRuntimeInspector,
    NetworkRuntimeSnapshot,
    RuntimeVerificationError,
    verify_runtime,
)
from kavernis.backends.networkd import (
    NetworkBackend,
    NetworkdApplyError,
    SystemdNetworkdBackend,
    apply,
)
from kavernis.config.errors import ConfigurationError
from kavernis.config.layout import (
    DESIRED_FILENAMES,
    MANDATORY_DESIRED_FILENAMES,
    NetworkDesiredState,
    desired_from_files,
)
from kavernis.config.network import (
    DevicesConfig,
    LogicalInterfacesConfig,
    RoutingConfig,
    parse_document,
)
from kavernis.config.resolver import resolve_network
from kavernis.core.network_activation import ServiceBackend, activate_network
from kavernis.core.network_candidate import NetworkCandidate, build_candidate
from kavernis.core.network_link_status import (
    ACTIVATION_ACTION,
    STABLE_PROPERTIES,
    DeviceStatus,
    LinkSettingState,
    changed_properties,
    declared_names,
    describe_devices,
    judge_ethernet,
    managed_names,
)
from kavernis.core.network_risk import (
    NetworkApplyRisk,
    NetworkNotice,
    NetworkRiskAcknowledgementRequired,
    assess_apply_risk,
)
from kavernis.core.network_transition import (
    NetworkTransitionPlan,
    draft_transition,
    plan_transition,
)
from kavernis.core.topology import resolve_topology
from kavernis.models.device import PhysicalSettings
from kavernis.models.interface import IPv6Settings
from kavernis.models.network import NetworkModel
from kavernis.models.prefix_delegation import DelegationStatus
from kavernis.models.router_advertisement import RouterAdvertisementStatus
from kavernis.state.history import DesiredStateHistory
from kavernis.state.lock import network_lock
from kavernis.state.models import (
    AppliedDomainState,
    ApplyCommit,
    ApplyOperationKind,
    ApplyOutcome,
    ArtifactDrift,
    CommitPhase,
    HistoryRevision,
)
from kavernis.state.sqlite import SQLiteStateStore
from kavernis.state.store import StateStore

NETWORK_DOMAIN = "network"
EDITABLE_RESOURCES = ("devices", "interfaces", "routing")


class DesiredStateChangedError(RuntimeError):
    """Raised when an edit would overwrite an externally changed desired state."""


class EditorFailedError(RuntimeError):
    """Raised when an editor exits unsuccessfully."""


class NetworkStatusKind(StrEnum):
    IN_SYNC = "in sync"
    PENDING_CHANGES = "pending changes"
    DRIFT_DETECTED = "drift detected"
    # The desired revision is applied, but this Kavernis would generate other
    # native artifacts (a software update): `plan` shows the reconciliation.
    RECONCILIATION_PENDING = "reconciliation pending"
    NOT_YET_APPLIED = "not yet applied"
    LINK_ACTIVATION_PENDING = "link activation pending"
    LINK_VERIFICATION_FAILED = "link verification failed"
    LINK_UNVERIFIED = "link configuration unverified"


@dataclass(frozen=True)
class NetworkStatus:
    kind: NetworkStatusKind
    desired_revision: str | None
    applied_revision: str | None
    drift: tuple[ArtifactDrift, ...]
    last_outcome: ApplyOutcome | None
    delegation: DelegationStatus | None = None
    devices: tuple[DeviceStatus, ...] = ()
    observation_error: str | None = None
    advertisements: tuple[RouterAdvertisementStatus, ...] = ()
    ra_pending: tuple[str, ...] = ()


@dataclass(frozen=True)
class NetworkStatePaths:
    devices_path: Path = Path("/etc/kavernis/network/devices.yaml")
    interfaces_path: Path = Path("/etc/kavernis/network/interfaces.yaml")
    routing_path: Path = Path("/etc/kavernis/network/routing.yaml")
    history_path: Path = Path("/var/lib/kavernis/history")
    database_path: Path = Path("/var/lib/kavernis/state.db")
    networkd_path: Path = Path("/etc/systemd/network")
    lock_path: Path = Path("/run/kavernis/network.lock")
    delegation: PrefixDelegationPaths = PrefixDelegationPaths()


class NetworkStateService:
    """Coordinate history, native apply, and applied metadata for network."""

    def __init__(
        self,
        paths: NetworkStatePaths = NetworkStatePaths(),
        history: DesiredStateHistory | None = None,
        store: StateStore | None = None,
        inspector: NetworkRuntimeInspector | None = None,
        backend: NetworkBackend | None = None,
        verification_timeout: float | None = None,
        reload_timeout: float = 15.0,
        services: ServiceBackend | None = None,
    ) -> None:
        inspection_timeout = (
            DEFAULT_VERIFICATION_TIMEOUT
            if verification_timeout is None
            else verification_timeout
        )
        if not all(
            isfinite(value) and value > 0
            for value in (inspection_timeout, reload_timeout)
        ):
            raise ValueError("network timeouts must be positive")
        self.inspector = inspector or LinuxNetworkRuntimeInspector()
        self._inspection_timeout = inspection_timeout
        self.verification_timeout = verification_timeout
        self.reload_timeout = reload_timeout
        self.paths = paths
        self.history = history or DesiredStateHistory(paths.history_path)
        self.store = store or SQLiteStateStore(paths.database_path)
        # Keep the low-level activation primitive injectable in focused unit
        # tests while all production orchestration depends on the backend API.
        self.backend = backend or SystemdNetworkdBackend(
            activation=lambda *args, **kwargs: apply(*args, **kwargs)
        )
        self.services: ServiceBackend = services or PrefixDelegationBackend(
            paths.delegation, reload_timeout
        )
        # Non-fatal findings of the last successful operation, for presentation.
        self.warnings: list[str] = []

    @contextmanager
    def network_write_transaction(self) -> Iterator[None]:
        """Acquire the reusable network desired-state write transaction lock.

        Callers such as a future HTTP API can use this boundary around loading,
        validating, and ``replace_desired_resource`` without knowing about
        ``fcntl`` or the lock-file location.
        """
        with network_lock(self.paths.lock_path):
            yield

    def desired_fingerprint(self) -> dict[str, str]:
        """Fingerprint desired-state bytes and the presence of every resource.

        An absent optional file is semantically an empty typed document, but it
        remains distinct here: creating or deleting it while an editor is open
        must be detected as a concurrent desired-state change.
        """
        return _fingerprint_files(_read_desired_files(self._desired_paths()))

    def _require_current(self, files: Mapping[str, bytes]) -> None:
        if self.desired_fingerprint() != _fingerprint_files(files):
            raise DesiredStateChangedError(
                "Network desired state changed externally; reload and retry."
            )

    def replace_desired_resource(
        self,
        resource: str,
        contents: bytes,
        baseline: dict[str, str],
    ) -> None:
        """Validate and atomically replace one resource inside a write transaction.

        The caller must own ``network_write_transaction``.  Checking all three
        fingerprints makes the operation suitable for future API optimistic
        concurrency without treating generated artifact hashes as revisions.

        The network lock and optimistic-concurrency transaction deliberately
        cover all three desired-state files.  Validation here deliberately
        covers only ``resource``: cross-resource resolution belongs to
        ``plan_network`` and ``apply``.
        """
        filename = _resource_filename(resource)
        _validate_desired_resource(resource, contents)
        if self.desired_fingerprint() != baseline:
            raise DesiredStateChangedError(
                "Network desired state changed externally while editing.\n\n"
                "The edited configuration was not installed because doing so could "
                "overwrite concurrent changes.\n\nReload the current configuration "
                "and retry."
            )
        rendered = _with_desired_header(resource, contents)
        _write_desired_atomically(self._desired_paths()[filename], rendered)

    def edit_resource(
        self,
        resource: str,
        invoke_editor: Callable[[Path], int],
        retry_invalid: Callable[[ConfigurationError], bool] | None = None,
    ) -> bool:
        """Edit one desired YAML resource safely; return whether it changed.

        Core retains ownership of locking, candidate lifecycle, resource
        validation, fingerprints, and atomic replacement.  The optional retry
        callback lets the CLI implement a visudo-like correction prompt without
        placing interactive input in business logic.  It receives a validation
        error and returns whether the same candidate should be edited again.
        """
        filename = _resource_filename(resource)
        with self.network_write_transaction():
            baseline = self.desired_fingerprint()
            path = self._desired_paths()[filename]
            original = (
                path.read_bytes()
                if path.exists()
                else _empty_desired_resource(resource)
            )
            editable_original = _with_desired_header(resource, original)
            descriptor, temporary_name = tempfile.mkstemp(
                prefix=f".kavernis-{resource}-",
                suffix=".yaml",
                dir=path.parent,
            )
            candidate_path = Path(temporary_name)
            try:
                with os.fdopen(descriptor, "wb") as temporary:
                    temporary.write(editable_original)
                    temporary.flush()
                    os.fsync(temporary.fileno())
                while True:
                    editor_status = invoke_editor(candidate_path)
                    if editor_status != 0:
                        raise EditorFailedError(
                            "editor exited with status "
                            f"{editor_status}; desired state was unchanged"
                        )
                    contents = candidate_path.read_bytes()
                    if contents == editable_original:
                        return False
                    try:
                        self.replace_desired_resource(resource, contents, baseline)
                    except ConfigurationError as error:
                        if retry_invalid is None or not retry_invalid(error):
                            return False
                        # Reopen this exact candidate; do not recopy live state.
                        continue
                    return True
            finally:
                if candidate_path.exists():
                    candidate_path.unlink()

    @contextmanager
    def _operation(self, operation: ApplyOperationKind) -> Iterator["_Progress"]:
        progress = _Progress()
        try:
            yield progress
        except NetworkRiskAcknowledgementRequired:
            # A refusal is decided before any apply attempt or history update.
            raise
        except BaseException as error:
            detail = f"{operation.value} stopped during {progress.phase}; " + (
                "rollback desired state already changed"
                if progress.desired_changed
                else "desired state not changed by operation"
            )
            error.add_note(detail)
            if progress.store_ready and progress.commit.phase in (
                CommitPhase.BEFORE_TRANSACTION,
                CommitPhase.TRANSACTION_STARTED,
            ):
                try:
                    self.store.record_failed_apply(
                        NETWORK_DOMAIN,
                        progress.revision,
                        "\n".join(
                            [
                                str(error) or type(error).__name__,
                                *getattr(error, "__notes__", []),
                            ]
                        ),
                        operation,
                    )
                except BaseException as recording_error:
                    error.add_note(
                        f"failure outcome could not be recorded: {recording_error}"
                    )
            raise

    def _applied_artifacts(self, applied: AppliedDomainState) -> Mapping[str, bytes]:
        """The exact bytes recorded as applied, never a regeneration of them.

        Rows written before schema 3 stored hashes only. Those bytes are adopted
        from the host, and only when every installed artifact still matches its
        recorded hash, so the baseline is proven rather than rebuilt by whatever
        generator this version happens to contain.
        """
        if applied.artifact_contents is not None:
            return applied.artifact_contents
        installed = {
            **self.backend.installed_artifacts(self.paths.networkd_path),
            **self.services.installed(),
        }
        digests = {
            name: hashlib.sha256(content).hexdigest()
            for name, content in installed.items()
        }
        if digests != dict(applied.artifact_hashes):
            raise NetworkdApplyError(
                "the applied artifacts were recorded before their bytes were "
                "stored and no longer match the host; reconcile the installation "
                "in a controlled maintenance environment"
            )
        return installed

    def _applied_model(self, applied: AppliedDomainState) -> NetworkModel:
        files = {
            name: self.history.read_revision(applied.revision, name)
            for name in self.history.file_names(applied.revision)
        }
        return _resolve(
            desired_from_files(files, "previous successfully applied revision")
        )

    def _applied_baseline(self, applied: AppliedDomainState) -> "AppliedBaseline":
        return AppliedBaseline(
            self._applied_model(applied),
            self._applied_artifacts(applied),
            applied.artifact_hashes,
            applied.artifact_contents is None,
        )

    def _drift(self, hashes: Mapping[str, str]) -> tuple[ArtifactDrift, ...]:
        """Compare every owned artifact on the host with its applied hash."""
        owned = {name: sha for name, sha in hashes.items() if self.services.owns(name)}
        native = {
            name: sha for name, sha in hashes.items() if not self.services.owns(name)
        }
        return (
            *self.backend.inspect_artifact_drift(native, self.paths.networkd_path),
            *self.services.inspect_artifact_drift(owned),
        )

    def _candidate_hashes(self, candidate: NetworkCandidate) -> dict[str, str]:
        return {
            **self.backend.artifact_hashes(candidate.networkd),
            **{
                name: hashlib.sha256(text.encode()).hexdigest()
                for name, text in candidate.services.items()
            },
        }

    def _prepare_transition(
        self,
        model: NetworkModel,
        progress: "_Progress",
    ) -> tuple[
        NetworkCandidate,
        "AppliedBaseline | None",
        NetworkTransitionPlan,
        NetworkApplyRisk,
    ]:
        # A first apply always installs at least one device file. Avoid creating
        # a state database when that initial activation has not been acknowledged.
        progress.store_ready = self.store.preflight(NETWORK_DOMAIN, initialize=False)
        applied = (
            self.store.get_domain_state(NETWORK_DOMAIN)
            if progress.store_ready
            else None
        )
        baseline = self._applied_baseline(applied) if applied is not None else None
        expected = baseline.hashes if baseline is not None else {}
        drift = self._drift(expected)
        if applied is None and drift:
            raise NetworkdApplyError(
                "managed artifacts exist without an applied baseline; reconcile "
                "the installation in a controlled maintenance environment"
            )
        if any(
            item.filename.endswith((".netdev", ".link"))
            and item.filename not in expected
            for item in drift
        ):
            raise NetworkdApplyError(
                "unexpected native device artifact has no applied identity; "
                "reconcile ownership before applying"
            )
        snapshot = self.inspector.inspect(
            self._inspection_timeout,
            ethernet=managed_names(model, baseline.model if baseline else None),
        )
        transition_plan = plan_transition(
            baseline.model if baseline is not None else None,
            model,
            snapshot,
        )
        binding = bind_ethernet(
            model,
            snapshot,
            baseline.artifacts if baseline else {},
            self.paths.networkd_path,
        )
        candidate = build_candidate(model, binding.identities)
        risk = assess_apply_risk(
            baseline.text() if baseline is not None else {},
            candidate.artifacts,
            transition_plan,
            drift,
            _notices(candidate),
            self.services.owns,
            binding.advisories,
        )
        return candidate, baseline, transition_plan, risk

    def preview(
        self, desired: NetworkDesiredState
    ) -> tuple[NetworkCandidate, NetworkTransitionPlan, NetworkApplyRisk]:
        """Render a side-effect-free transition preview for the operator.

        If an applied database already exists, the preview reconstructs its
        immutable model and reads the Linux snapshot so structural operations
        are shown against the real baseline. A first-use preview has no
        baseline to inspect and is explicitly a declarative draft only.

        The comparison is against the artifacts recorded as applied, so a
        Kavernis update that generates other artifacts from an unchanged YAML
        shows up here as an ordinary, reviewable change.
        """
        model = _resolve(desired)
        applied = (
            self.store.get_domain_state(NETWORK_DOMAIN)
            if self.paths.database_path.exists()
            else None
        )
        if applied is None:
            binding = EthernetBinding({})
            if requires_binding(model):
                binding = bind_ethernet(
                    model,
                    self.inspector.inspect(
                        self._inspection_timeout, ethernet=managed_names(model)
                    ),
                    {},
                    self.paths.networkd_path,
                )
            candidate = build_candidate(model, binding.identities)
            transition = draft_transition(None, model)
            return (
                candidate,
                transition,
                assess_apply_risk(
                    {},
                    candidate.artifacts,
                    transition,
                    (),
                    _notices(candidate),
                    self.services.owns,
                    binding.advisories,
                ),
            )
        baseline = self._applied_baseline(applied)
        snapshot = self.inspector.inspect(
            self._inspection_timeout, ethernet=managed_names(model, baseline.model)
        )
        binding = bind_ethernet(
            model, snapshot, baseline.artifacts, self.paths.networkd_path
        )
        candidate = build_candidate(model, binding.identities)
        transition = plan_transition(
            baseline.model,
            model,
            snapshot,
        )
        return (
            candidate,
            transition,
            assess_apply_risk(
                baseline.text(),
                candidate.artifacts,
                transition,
                self._drift(applied.artifact_hashes),
                _notices(candidate),
                self.services.owns,
                binding.advisories,
            ),
        )

    def _activate(
        self,
        candidate: NetworkCandidate,
        model: NetworkModel,
        baseline: "AppliedBaseline | None",
        transition_plan: NetworkTransitionPlan,
        revision: str,
        operation: ApplyOperationKind,
        progress: "_Progress",
    ) -> None:
        previous = baseline.model if baseline is not None else None
        recovery_matches = baseline is not None and not self._drift(baseline.hashes)
        desired_files = {
            name: content.encode() for name, content in candidate.files.items()
        }
        previous_files = baseline.artifacts if baseline else {}
        desired_links = recorded_links(desired_files)
        previous_links = recorded_links(previous_files)
        desired_bound = recorded_identities(desired_files)
        previous_bound = recorded_identities(previous_files)
        physical_ifindices = dict(transition_plan.physical_ifindices)
        process_physical = bool(desired_bound or previous_bound or physical_ifindices)
        # Only the devices this transaction changed may make it fail.
        touched = {change.device_id for change in transition_plan.physical_changes}
        touched.update(
            identifier
            for identifier, (name, _) in desired_links.items()
            if identifier not in previous_links or previous_links[identifier][0] != name
        )
        before_runtime = (
            self.inspector.inspect(
                self._inspection_timeout, ethernet=managed_names(model, previous)
            )
            if process_physical
            else None
        )
        # Policy bound to hardware that is gone or replaced is being withdrawn,
        # not restored, so recovery cannot be asked to verify that identity.
        recoverable = _intact_bindings(previous, previous_bound, before_runtime)
        physical_warnings = _released_warnings(transition_plan)

        reconfigure = (
            self.backend.reconfigure_link
            if transition_plan.mtu_changes or transition_plan.has_structural_operations
            else None
        )

        def verify() -> None:
            verify_runtime(
                model,
                self.inspector,
                self.paths.networkd_path,
                previous,
                timeout=self.verification_timeout,
                reconfigure=reconfigure,
            )
            if process_physical:
                # Driver queries cost a subprocess per NIC, so they run once on
                # the converged state instead of on every verification poll.
                snapshot = self.inspector.inspect(
                    self._inspection_timeout, ethernet=managed_names(model)
                )
                _verify_physical_devices(
                    model, snapshot, physical_ifindices, desired_bound
                )
                verdict = judge_ethernet(
                    describe_devices(
                        model,
                        model,
                        snapshot,
                        desired_files,
                        self.paths.networkd_path,
                    ),
                    touched,
                )
                if verdict.failures:
                    raise RuntimeVerificationError("; ".join(verdict.failures))
                physical_warnings.extend(verdict.warnings)

        def verify_recovery() -> None:
            if previous is None or not recovery_matches:
                raise RuntimeVerificationError(
                    "no matching previous applied artifact baseline; runtime "
                    "restoration cannot be verified"
                )
            verify_runtime(
                previous,
                self.inspector,
                self.paths.networkd_path,
                model,
                timeout=self.verification_timeout,
                reconfigure=reconfigure,
            )
            if process_physical:
                snapshot = self.inspector.inspect(
                    self._inspection_timeout, ethernet=managed_names(previous)
                )
                _verify_physical_devices(
                    previous, snapshot, physical_ifindices, recoverable
                )
                if before_runtime is not None:
                    earlier = {link.name: link for link in before_runtime.links}
                    current = {link.name: link for link in snapshot.links}
                    for device in previous.devices:
                        if device.id not in previous_bound | desired_bound:
                            continue
                        if changed_properties(
                            earlier.get(device.name),
                            current.get(device.name),
                            STABLE_PROPERTIES,
                        ):
                            raise RuntimeVerificationError(
                                f"{device.name}: physical runtime changed "
                                "across recovery"
                            )

        def record() -> None:
            self.store.record_successful_apply(
                NETWORK_DOMAIN,
                revision,
                self._candidate_hashes(candidate),
                operation,
                commit=progress.commit,
                artifact_contents={
                    name: text.encode() for name, text in candidate.artifacts.items()
                },
            )

        if before_runtime is not None:
            _verify_physical_devices(
                model, before_runtime, physical_ifindices, desired_bound
            )
        if baseline is not None and baseline.needs_adoption:
            self.store.adopt_artifact_contents(NETWORK_DOMAIN, baseline.artifacts)
        self.warnings = activate_network(
            backend=self.backend,
            services=self.services,
            candidate=candidate,
            directory=self.paths.networkd_path,
            model=model,
            verify=verify,
            verify_recovery=verify_recovery,
            record=record,
            commit=progress.commit,
            reload_timeout=self.reload_timeout,
            transition_plan=transition_plan,
        )
        self.warnings.extend(physical_warnings)

    def apply(
        self,
        *,
        confirmed: bool = False,
        report_risk: Callable[[NetworkApplyRisk], None] | None = None,
    ) -> NetworkCandidate:
        self.warnings = []
        with (
            self.network_write_transaction(),
            self._operation(ApplyOperationKind.APPLY) as progress,
        ):
            desired = load_network(self.paths)
            self._require_current(desired.files)
            model = _resolve(desired)
            candidate, baseline, transition_plan, risk = self._prepare_transition(
                model, progress
            )
            if risk.requires_confirmation and not confirmed:
                raise NetworkRiskAcknowledgementRequired(risk)
            if report_risk is not None:
                report_risk(risk)
            self._require_current(desired.files)
            if not progress.store_ready:
                progress.store_ready = self.store.preflight(
                    NETWORK_DOMAIN, initialize=True
                )
            revision = self.history.snapshot(
                desired.files, "apply network desired state"
            )
            progress.revision = revision
            self._require_current(desired.files)
            progress.phase = "native transaction (recovery details below)"
            self._activate(
                candidate,
                model,
                baseline,
                transition_plan,
                revision,
                ApplyOperationKind.APPLY,
                progress,
            )
        return candidate

    def status(self, files: dict[str, bytes]) -> NetworkStatus:
        desired_revision = self.history.revision_for_contents(files)
        applied = self.store.get_domain_state(NETWORK_DOMAIN)
        last_outcome = self.store.get_last_apply_outcome(NETWORK_DOMAIN)
        applied_model = self._applied_model(applied) if applied is not None else None
        applied_contents = applied.artifact_contents if applied else None
        identities = recorded_identities(applied_contents or {})
        devices: tuple[DeviceStatus, ...] = ()
        observation_error = None
        ra_pending: tuple[str, ...] = ()
        try:
            model = _resolve(desired_from_files(files, "current network configuration"))
            ra_pending = _pending_ra(model, applied_model)
            devices = describe_devices(
                model,
                applied_model,
                self.inspector.inspect(
                    self._inspection_timeout,
                    ethernet=declared_names(model, applied_model),
                ),
                applied_contents or {},
                self.paths.networkd_path,
            )
        except (ConfigurationError, RuntimeVerificationError, ValueError) as error:
            observation_error = str(error)
        if applied is None:
            return NetworkStatus(
                NetworkStatusKind.NOT_YET_APPLIED,
                desired_revision,
                None,
                (),
                last_outcome,
                devices=devices,
                observation_error=observation_error,
                ra_pending=ra_pending,
            )
        delegation = None
        advertisements: tuple[RouterAdvertisementStatus, ...] = ()
        if any(self.services.owns(name) for name in applied.artifact_hashes):
            exact = self._applied_artifacts(applied)
            delegation = self.services.observe(exact)
            if RA_UNIT in exact:
                advertisements = self.services.observe_ra(exact)
        if desired_revision != applied.revision:
            matches = desired_revision is None and self.history.contents_match(
                applied.revision, files
            )
            if not matches:
                return NetworkStatus(
                    NetworkStatusKind.PENDING_CHANGES,
                    desired_revision,
                    applied.revision,
                    (),
                    last_outcome,
                    delegation,
                    devices,
                    observation_error,
                    advertisements,
                    ra_pending,
                )
            desired_revision = applied.revision
        drift = self._drift(applied.artifact_hashes)
        if drift:
            kind = NetworkStatusKind.DRIFT_DETECTED
        elif self._regenerated(files, applied, identities):
            kind = NetworkStatusKind.RECONCILIATION_PENDING
        else:
            link_states = {
                state
                for device in devices
                for state in (
                    device.activation,
                    *(setting.state for setting in device.settings),
                )
            }
            if LinkSettingState.FAILED in link_states:
                kind = NetworkStatusKind.LINK_VERIFICATION_FAILED
            elif LinkSettingState.PENDING_ACTIVATION in link_states:
                kind = NetworkStatusKind.LINK_ACTIVATION_PENDING
            elif LinkSettingState.UNKNOWN in link_states or (
                observation_error
                and applied_model is not None
                and any(
                    isinstance(device.settings, PhysicalSettings)
                    and (
                        device.settings.manages_link
                        or device.settings.enabled is not None
                    )
                    for device in applied_model.devices
                )
            ):
                kind = NetworkStatusKind.LINK_UNVERIFIED
            else:
                kind = NetworkStatusKind.IN_SYNC
        return NetworkStatus(
            kind,
            desired_revision,
            applied.revision,
            drift,
            last_outcome,
            delegation,
            devices,
            observation_error,
            advertisements,
            ra_pending,
        )

    def _regenerated(
        self,
        files: Mapping[str, bytes],
        applied: AppliedDomainState,
        identities: Mapping[str, EthernetIdentity],
    ) -> bool:
        """Whether this Kavernis would generate other artifacts for the same YAML."""
        try:
            candidate = plan_network(
                desired_from_files(dict(files), "current network configuration"),
                identities,
            )
        except (ConfigurationError, ValueError):
            return False
        return self._candidate_hashes(candidate) != dict(applied.artifact_hashes)

    def history_revisions(self) -> list[HistoryRevision]:
        return self.history.list_revisions()

    def diff(self, files: dict[str, bytes], revision: str) -> str:
        historical_files = set(self.history.file_names(revision))
        return "".join(
            "".join(
                difflib.unified_diff(
                    (
                        self.history.read_revision(revision, filename)
                        if filename in historical_files
                        else b""
                    )
                    .decode()
                    .splitlines(keepends=True),
                    contents.decode().splitlines(keepends=True),
                    fromfile=f"{filename}@{revision[:12]}",
                    tofile=f"{filename} (current)",
                )
            )
            for filename in sorted(set(files) | historical_files)
            for contents in (files.get(filename, b""),)
        )

    def rollback(
        self,
        revision: str,
        *,
        confirmed: bool = False,
        report_risk: Callable[[NetworkApplyRisk], None] | None = None,
    ) -> NetworkCandidate:
        self.warnings = []
        with (
            self.network_write_transaction(),
            self._operation(ApplyOperationKind.ROLLBACK) as progress,
        ):
            previous = _read_desired_files(self._desired_paths())
            history_files = set(self.history.file_names(revision))
            if not set(MANDATORY_DESIRED_FILENAMES).issubset(history_files):
                raise ConfigurationError(
                    f"revision {revision} does not contain mandatory network resources"
                )
            files = {
                filename: self.history.read_revision(revision, filename)
                for filename in DESIRED_FILENAMES
                if filename in history_files
            }
            desired = desired_from_files(files, f"revision {revision}")
            model = _resolve(desired)
            candidate, baseline, transition_plan, risk = self._prepare_transition(
                model, progress
            )
            # Do not overwrite an uncommitted desired state during recovery. Its
            # exact bytes and optional-resource presence become a normal immutable
            # desired-state revision, never an applied-state revision.
            outgoing = desired_from_files(previous, "current network configuration")
            _resolve(outgoing)
            if risk.requires_confirmation and not confirmed:
                raise NetworkRiskAcknowledgementRequired(risk)
            if report_risk is not None:
                report_risk(risk)
            if self.history.revision_for_contents(previous) is None:
                self.history.snapshot(
                    previous, "preserve network desired state before rollback"
                )
            written_files = {
                filename: _with_desired_header(_filename_resource(filename), contents)
                for filename, contents in files.items()
            }
            self._require_current(previous)
            if not progress.store_ready:
                progress.store_ready = self.store.preflight(
                    NETWORK_DOMAIN, initialize=True
                )
            progress.phase = "rollback desired-state replacement"
            try:
                progress.desired_changed = True
                self._replace_desired_files(written_files)
                new_revision = self.history.snapshot(
                    written_files, f"rollback network to {revision[:12]}"
                )
            except BaseException as error:
                # Before native activation, restore the prior desired resource set
                # if a file replacement or history operation failed. Recovery
                # failures propagate; they must never be silently discarded.
                try:
                    self._replace_desired_files(previous)
                    progress.desired_changed = False
                    error.add_note(
                        "previous desired resources restored; "
                        "native mutation not started"
                    )
                except BaseException as recovery_error:
                    error.add_note(f"desired-state recovery failed: {recovery_error}")
                raise
            progress.revision = new_revision
            self._require_current(written_files)
            progress.phase = "native transaction (recovery details below)"
            self._activate(
                candidate,
                model,
                baseline,
                transition_plan,
                new_revision,
                ApplyOperationKind.ROLLBACK,
                progress,
            )
        return candidate

    def _replace_desired_files(self, files: Mapping[str, bytes]) -> None:
        for filename, path in self._desired_paths().items():
            if filename in files:
                _write_desired_atomically(path, files[filename])
            else:
                _remove_desired(path)

    def _desired_paths(self) -> dict[str, Path]:
        return {
            "network/devices.yaml": self.paths.devices_path,
            "network/interfaces.yaml": self.paths.interfaces_path,
            "network/routing.yaml": self.paths.routing_path,
        }


@dataclass(frozen=True)
class AppliedBaseline:
    """The last applied revision: its model and the exact artifacts installed.

    The artifacts are the recorded bytes. Nothing here depends on the current
    generators, so a Kavernis update cannot invalidate the baseline.
    """

    model: NetworkModel
    artifacts: Mapping[str, bytes]
    hashes: Mapping[str, str]
    needs_adoption: bool = False

    def text(self) -> dict[str, str]:
        return {name: content.decode() for name, content in self.artifacts.items()}


@dataclass
class _Progress:
    phase: str = "preflight before native mutation"
    revision: str | None = None
    desired_changed: bool = False
    store_ready: bool = False
    commit: ApplyCommit = field(default_factory=ApplyCommit)


def _resolve(desired: NetworkDesiredState) -> NetworkModel:
    return resolve_topology(
        resolve_network(desired.devices, desired.interfaces, desired.routing)
    )


def _verify_physical_devices(
    model: NetworkModel,
    snapshot: NetworkRuntimeSnapshot,
    ifindices: Mapping[str, int],
    bindings: Mapping[str, EthernetIdentity],
) -> None:
    observed = {link.name: link for link in snapshot.links}
    for device in model.devices:
        expected_index, binding = ifindices.get(device.name), bindings.get(device.id)
        if expected_index is None and binding is None:
            continue
        link = observed.get(device.name)
        if link is None or (
            expected_index is not None and link.ifindex != expected_index
        ):
            raise RuntimeVerificationError(
                f"{device.name}: physical link disappeared or changed identity"
            )
        if binding is not None and EthernetIdentity.observe(link) != binding:
            raise RuntimeVerificationError(
                f"{device.name}: physical Ethernet identity changed"
            )


def _intact_bindings(
    previous: NetworkModel | None,
    bound: Mapping[str, EthernetIdentity],
    runtime: NetworkRuntimeSnapshot | None,
) -> dict[str, EthernetIdentity]:
    """Recorded identities that still describe the NIC using their device name."""
    if previous is None or runtime is None:
        return {}
    names = {device.id: device.name for device in previous.devices}
    observed = {link.name: link for link in runtime.links}
    return {
        identifier: identity
        for identifier, identity in bound.items()
        if EthernetIdentity.observe(observed.get(names.get(identifier, ""))) == identity
    }


def _released_warnings(plan: NetworkTransitionPlan) -> list[str]:
    """Properties Kavernis stopped managing keep their live value."""
    released: dict[str, list[str]] = {}
    for change in plan.physical_changes:
        if change.after is None and change.before is not None:
            if change.property != "enabled":
                released.setdefault(change.device_name, []).append(change.property)
    return [
        f"{name}: released {', '.join(properties)}; the live value is kept until "
        "the NIC is reinitialized and Kavernis does not choose a replacement. "
        f"{ACTIVATION_ACTION}."
        for name, properties in sorted(released.items())
    ]


def _read_desired_files(paths: Mapping[str, Path]) -> dict[str, bytes]:
    files: dict[str, bytes] = {}
    for filename, path in paths.items():
        try:
            files[filename] = path.read_bytes()
        except FileNotFoundError:
            continue
    return files


def _fingerprint_files(files: Mapping[str, bytes]) -> dict[str, str]:
    return {
        filename: (
            f"present:{hashlib.sha256(files[filename]).hexdigest()}"
            if filename in files
            else "absent"
        )
        for filename in DESIRED_FILENAMES
    }


def load_network(paths: NetworkStatePaths) -> NetworkDesiredState:
    """Load the sole supported layout, preserving optional file presence."""
    files: dict[str, bytes] = {}
    for filename, path in zip(
        DESIRED_FILENAMES,
        (
            paths.devices_path,
            paths.interfaces_path,
            paths.routing_path,
        ),
        strict=True,
    ):
        try:
            files[filename] = path.read_bytes()
        except FileNotFoundError as error:
            if filename in MANDATORY_DESIRED_FILENAMES:
                raise ConfigurationError(
                    f"cannot load mandatory {filename}: {error}"
                ) from error
        except OSError as error:
            raise ConfigurationError(f"cannot load {filename}: {error}") from error
    return desired_from_files(files, "network configuration")


def plan_network(
    desired: NetworkDesiredState,
    ethernet_identities: Mapping[str, EthernetIdentity] | None = None,
) -> NetworkCandidate:
    """Resolve complete network intent and generate a validated candidate."""
    return build_candidate(_resolve(desired), ethernet_identities)


def _pending_ra(model: NetworkModel, applied: NetworkModel | None) -> tuple[str, ...]:
    def enabled(intent: NetworkModel | None) -> dict[str, tuple[str, IPv6Settings]]:
        if intent is None:
            return {}
        names = {device.id: device.name for device in intent.devices}
        return {
            interface.id: (
                names[interface.device],
                interface.addressing.ipv6,
            )
            for interface in intent.interfaces
            if interface.addressing.ipv6.ra.enabled
        }

    desired, existing = enabled(model), enabled(applied)
    return tuple(
        f"{interface} ({'enabled' if interface in desired else 'disabled'})"
        for interface in sorted(desired.keys() | existing.keys())
        if desired.get(interface) != existing.get(interface)
    )


def _notices(candidate: NetworkCandidate) -> tuple[NetworkNotice, ...]:
    notices = []
    if candidate.delegation is not None:
        notices.append(NetworkNotice.DELEGATED_PREFIX_EXPOSURE)
    if POLICY in candidate.service_review:
        notices.append(NetworkNotice.ROUTER_ADVERTISEMENT_EXPOSURE)
    return tuple(notices)


def _validate_desired_resource(resource: str, contents: bytes) -> None:
    """Validate one document; cross-resource rules run during planning."""
    source = f"edited {resource} configuration"
    if resource == "devices":
        parse_document(contents, DevicesConfig, source)
    elif resource == "interfaces":
        parse_document(contents, LogicalInterfacesConfig, source)
    elif resource == "routing":
        parse_document(contents, RoutingConfig, source)
    else:
        raise ValueError(f"unsupported network resource: {resource}")


def _write_desired_atomically(path: Path, contents: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    metadata = path.stat() if path.exists() else None
    mode = metadata.st_mode & 0o777 if metadata else 0o644
    descriptor, temporary_name = tempfile.mkstemp(prefix=".kavernis-", dir=path.parent)
    try:
        with os.fdopen(descriptor, "wb") as temporary:
            temporary.write(contents)
            temporary.flush()
            os.fsync(temporary.fileno())
        os.chmod(temporary_name, mode)
        if metadata is not None:
            os.chown(temporary_name, metadata.st_uid, metadata.st_gid)
        os.replace(temporary_name, path)
        directory_descriptor = os.open(path.parent, os.O_DIRECTORY)
        try:
            os.fsync(directory_descriptor)
        finally:
            os.close(directory_descriptor)
    except BaseException as error:
        try:
            os.unlink(temporary_name)
        except FileNotFoundError:
            pass
        except OSError as cleanup_error:
            error.add_note(f"temporary-file cleanup failed: {cleanup_error}")
        raise


def _remove_desired(path: Path) -> None:
    """Remove an optional desired-state file and persist the directory change."""
    try:
        path.unlink()
    except FileNotFoundError:
        return
    directory_descriptor = os.open(path.parent, os.O_DIRECTORY)
    try:
        os.fsync(directory_descriptor)
    finally:
        os.close(directory_descriptor)


def _resource_filename(resource: str) -> str:
    if resource not in EDITABLE_RESOURCES:
        raise ValueError(f"unsupported network resource: {resource}")
    return f"network/{resource}.yaml"


def _filename_resource(filename: str) -> str:
    return Path(filename).stem


def _with_desired_header(resource: str, contents: bytes) -> bytes:
    header = (
        "# Kavernis desired-state configuration.\n"
        "# Direct editing is not supported.\n"
        f'# Use "kavernis edit {resource}" to modify this file safely.\n\n'
    ).encode()
    return contents if contents.startswith(header) else header + contents


def _empty_desired_resource(resource: str) -> bytes:
    if resource == "routing":
        return b"version: 2\ngateways: []\nroutes: []\n"
    raise ConfigurationError(f"{resource}.yaml is mandatory and cannot be initialized")
