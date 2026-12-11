"""Conservative connectivity-risk classification for planned network changes."""

from collections.abc import Mapping
from dataclasses import dataclass

from kavernis.core.network_transition import (
    MtuChange,
    NetworkTransitionPlan,
    TransitionOperation,
)
from kavernis.state.models import ArtifactDrift


@dataclass(frozen=True)
class NetworkArtifactChange:
    filename: str
    before: str | None
    after: str | None


@dataclass(frozen=True)
class NetworkApplyRisk:
    artifacts: tuple[NetworkArtifactChange, ...]
    operations: tuple[TransitionOperation, ...]
    drift: tuple[ArtifactDrift, ...]
    mtu_changes: tuple[MtuChange, ...] = ()

    @property
    def requires_confirmation(self) -> bool:
        return bool(self.artifacts or self.operations or self.drift or self.mtu_changes)


class NetworkRiskAcknowledgementRequired(RuntimeError):
    """The planned operation requires explicit connectivity-risk acknowledgement."""

    def __init__(self, risk: NetworkApplyRisk) -> None:
        super().__init__("disruptive network changes require risk acknowledgement")
        self.risk = risk


def assess_apply_risk(
    applied: Mapping[str, str],
    candidate: Mapping[str, str],
    transition: NetworkTransitionPlan,
    drift: tuple[ArtifactDrift, ...],
) -> NetworkApplyRisk:
    """Flag any native content change, structural operation, or drift repair.

    Equal generated files allow display-only edits and other equivalent intent.
    New or unrecognized native settings are covered without a directive allowlist.
    """
    changes = tuple(
        NetworkArtifactChange(filename, applied.get(filename), candidate.get(filename))
        for filename in sorted(applied.keys() | candidate.keys())
        if applied.get(filename) != candidate.get(filename)
    )
    return NetworkApplyRisk(
        changes, transition.operations, drift, transition.mtu_changes
    )
