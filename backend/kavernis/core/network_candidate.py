"""The complete generated native configuration of one network revision."""

from collections.abc import Mapping
from dataclasses import dataclass, field

from kavernis.backends import dhcpv6_pd
from kavernis.backends.network_links import EthernetIdentity
from kavernis.backends.networkd import NetworkdConfiguration, generate
from kavernis.models.delegation_view import ResolvedDelegation, resolve_delegation
from kavernis.models.network import NetworkModel


@dataclass(frozen=True)
class NetworkCandidate:
    """Every native artifact a revision generates, by the backend that owns it.

    ``networkd`` holds the link and addressing files. ``services`` holds the
    artifacts of the service backends (today dhcpcd, the reconciler and radvd).
    Both share one revision, one set of recorded hashes and one transaction.
    """

    networkd: NetworkdConfiguration
    services: Mapping[str, str] = field(default_factory=dict)
    # The subset of ``services`` worth showing to an operator reviewing a plan.
    service_review: Mapping[str, str] = field(default_factory=dict)
    delegation: ResolvedDelegation | None = None

    @property
    def files(self) -> Mapping[str, str]:
        return self.networkd.files

    @property
    def artifacts(self) -> dict[str, str]:
        return {**self.networkd.files, **self.services}


def build_candidate(
    model: NetworkModel,
    ethernet_identities: Mapping[str, EthernetIdentity] | None = None,
) -> NetworkCandidate:
    """Generate and validate every native artifact for a resolved model."""
    networkd = generate(model, ethernet_identities)
    services = dhcpv6_pd.generate(model)
    dhcpv6_pd.validate(services)
    return NetworkCandidate(
        networkd,
        services,
        dhcpv6_pd.reviewable(services),
        resolve_delegation(model),
    )
