"""Run one network transaction across the networkd backend and service backends.

networkd owns links and addressing. Service backends (today the DHCPv6-PD units)
own daemons that depend on those links. Core orders their steps so that one
revision either becomes active everywhere or is put back:

    prepare          read-only checks; nothing has changed if one fails
    quiesce          stop the previous services
    networkd         install, reload, verify
    withdraw         a configuration being removed: its addresses, after networkd
    install/activate new service artifacts, started only after networkd verified
    record           applied state, durably

A failure before the record is durable restores networkd first (it owns the
links), then the services. After a durable or uncertain record nothing is
reverted: the outcome is reported, never guessed.
"""

from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Protocol

from kavernis.backends.networkd import NetworkBackend
from kavernis.core.network_candidate import NetworkCandidate
from kavernis.core.network_transition import NetworkTransitionPlan
from kavernis.models.network import NetworkModel
from kavernis.models.prefix_delegation import DelegationStatus
from kavernis.models.router_advertisement import RouterAdvertisementStatus
from kavernis.state.models import ApplyCommit, ArtifactDrift, CommitPhase


class ServiceBackend(Protocol):
    """Native service artifacts that run after, and depend on, networkd."""

    def owns(self, filename: str) -> bool: ...

    def installed(self) -> dict[str, bytes]: ...

    def inspect_artifact_drift(
        self, expected: Mapping[str, str]
    ) -> tuple[ArtifactDrift, ...]: ...

    def prepare(
        self, desired: Mapping[str, str], installed: Mapping[str, bytes]
    ) -> None: ...

    def quiesce(
        self,
        installed: Mapping[str, bytes],
        desired: Mapping[str, bytes] | None = None,
        *,
        structural: bool = False,
    ) -> None: ...

    def withdraw(self, installed: Mapping[str, bytes]) -> None: ...

    def install(self, artifacts: Mapping[str, bytes]) -> None: ...

    def activate(self, artifacts: Mapping[str, bytes]) -> None: ...

    def all_active(self, artifacts: Mapping[str, bytes]) -> bool: ...

    def abort(self, previous: Mapping[str, bytes]) -> list[str]: ...

    def resume(self, previous: Mapping[str, bytes]) -> list[str]: ...

    def collect_garbage(self, applied: Mapping[str, str]) -> list[str]: ...

    def observe(self, applied: Mapping[str, bytes]) -> DelegationStatus | None: ...

    def observe_ra(
        self, applied: Mapping[str, bytes]
    ) -> tuple[RouterAdvertisementStatus, ...]: ...


def activate_network(
    *,
    backend: NetworkBackend,
    services: ServiceBackend,
    candidate: NetworkCandidate,
    directory: Path,
    model: NetworkModel,
    verify: Callable[[], None],
    verify_recovery: Callable[[], None],
    record: Callable[[], None],
    commit: ApplyCommit,
    reload_timeout: float,
    transition_plan: NetworkTransitionPlan,
) -> list[str]:
    """Activate a candidate everywhere or restore what was running. Returns warnings."""
    installed = services.installed()
    desired = {name: text.encode() for name, text in candidate.services.items()}
    services.prepare(candidate.services, installed)
    # A structural topology change can recreate the links the services run on.
    changed = installed != desired or (
        bool(installed) and transition_plan.has_structural_operations
    )
    touched = False

    def record_after_services() -> None:
        nonlocal touched
        if changed:
            touched = True
            if installed and not desired:
                # networkd is verified; only now is the configuration withdrawn.
                services.withdraw(installed)
            services.install(desired)
        if desired and (changed or not services.all_active(desired)):
            touched = True
            services.activate(desired)
        record()

    try:
        if changed:
            touched = True
            services.quiesce(
                installed,
                desired,
                structural=transition_plan.has_structural_operations,
            )
        backend.activate(
            candidate.networkd,
            directory,
            model=model,
            verify=verify,
            verify_recovery=verify_recovery,
            record=record_after_services,
            commit=commit,
            reload_timeout=reload_timeout,
            transition_plan=transition_plan,
        )
    except BaseException as error:
        if commit.phase in (CommitPhase.COMMITTED, CommitPhase.COMMIT_ATTEMPTED):
            # The backend already reported it; the record decides, not us.
            raise
        if touched:
            # networkd has restored itself by now; put the services back too.
            for note in (*services.abort(installed), *services.resume(installed)):
                error.add_note(note)
        raise
    return services.collect_garbage(candidate.services)
