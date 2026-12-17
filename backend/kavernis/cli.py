"""Command line interface for Kavernis desired-state operations."""

import argparse
import difflib
import os
import shlex
import subprocess
import sys
from collections.abc import Sequence
from itertools import islice
from pathlib import Path

from kavernis.backends.dhcpv6_pd import RA_UNIT, PrefixDelegationError
from kavernis.backends.network_runtime import RuntimeVerificationError
from kavernis.backends.networkd import NetworkdApplyError
from kavernis.config.errors import ConfigurationError
from kavernis.core.network import (
    NETWORK_DOMAIN,
    DesiredStateChangedError,
    EditorFailedError,
    NetworkStatePaths,
    NetworkStateService,
    NetworkStatus,
    load_network,
)
from kavernis.core.network_candidate import NetworkCandidate
from kavernis.core.network_link_status import ACTIVATION_ACTION, LinkSettingState, Value
from kavernis.core.network_risk import (
    NetworkApplyRisk,
    NetworkNotice,
    NetworkRiskAcknowledgementRequired,
)
from kavernis.core.network_transition import (
    NetworkTransitionPlan,
    TransitionOperationKind,
)
from kavernis.models.delegation_view import ResolvedDelegation
from kavernis.models.device import DeviceKind
from kavernis.state.history import HistoryError
from kavernis.state.lock import LockUnavailableError
from kavernis.state.models import ApplyOutcomeKind
from kavernis.state.sqlite import StateStoreError

DEVICES_PATH = "/etc/kavernis/network/devices.yaml"
INTERFACES_PATH = "/etc/kavernis/network/interfaces.yaml"
ROUTING_PATH = "/etc/kavernis/network/routing.yaml"
HISTORY_PATH = "/var/lib/kavernis/history"
STATE_DATABASE_PATH = "/var/lib/kavernis/state.db"
NETWORKD_PATH = "/etc/systemd/network"
STATE_LOCK_PATH = "/run/kavernis/network.lock"
CONFIRM_HELP = "acknowledge that network changes may interrupt remote access"


def main(arguments: Sequence[str] | None = None) -> int:
    """Run the Kavernis command line interface."""
    parser = argparse.ArgumentParser(prog="kavernis")
    action = parser.add_subparsers(dest="action", required=True)
    for name, help_text in (
        ("plan", "generate and validate configuration without applying it"),
        ("apply", "generate, validate, and apply configuration"),
        ("status", "show desired, applied, and observed network state"),
        ("history", "show desired-state revision history"),
    ):
        command = action.add_parser(name, help=help_text, allow_abbrev=False)
        command.add_argument("resource", choices=("network",))
        if name == "apply":
            command.add_argument("--confirm", action="store_true", help=CONFIRM_HELP)
    edit_command = action.add_parser(
        "edit", help="safely edit one network desired-state resource"
    )
    edit_command.add_argument("resource", choices=("devices", "interfaces", "routing"))
    diff_command = action.add_parser("diff", help="show desired-state differences")
    diff_command.add_argument("resource", choices=("network",))
    diff_command.add_argument("revision", nargs="?")
    rollback_command = action.add_parser(
        "rollback", help="restore and apply a revision", allow_abbrev=False
    )
    rollback_command.add_argument("resource", choices=("network",))
    rollback_command.add_argument("revision")
    rollback_command.add_argument("--confirm", action="store_true", help=CONFIRM_HELP)

    parsed = parser.parse_args(arguments)
    try:
        service = _state_service()
        if parsed.action == "history":
            for history_revision in service.history_revisions():
                print(
                    f"{history_revision.identifier[:12]} "
                    f"{history_revision.created_at.isoformat()} "
                    f"{history_revision.message}"
                )
        elif parsed.action == "rollback":
            candidate = service.rollback(
                parsed.revision,
                confirmed=parsed.confirm,
                report_risk=_report_risk,
            )
            print(
                "Rolled back and applied "
                f"{len(candidate.files)} systemd-networkd file(s)."
            )
            _print_activation_summary(candidate, service.warnings)
        elif parsed.action == "edit":
            changed = service.edit_resource(
                parsed.resource, _invoke_editor, _retry_invalid_edit
            )
            print("Updated desired state." if changed else "No changes.")
        elif parsed.action == "apply":
            candidate = service.apply(
                confirmed=parsed.confirm, report_risk=_report_risk
            )
            print(f"Applied {len(candidate.files)} systemd-networkd file(s).")
            _print_activation_summary(candidate, service.warnings)
        else:
            desired = load_network(service.paths)
            if parsed.action == "plan":
                candidate, transition, risk = service.preview(desired)
                _print_candidate(candidate, transition)
                if risk.requires_confirmation:
                    _print_risk_warning(risk, ["apply", "network"])
                else:
                    _print_notices(risk)
                    _print_advisories(risk)
            else:
                if parsed.action == "status":
                    _print_status(service.status(desired.files))
                else:
                    applied = service.store.get_domain_state(NETWORK_DOMAIN)
                    revision = parsed.revision or (
                        applied.revision if applied else None
                    )
                    if revision is None:
                        raise ValueError(
                            "network has not yet been successfully applied"
                        )
                    print(service.diff(desired.files, revision), end="")
    except NetworkRiskAcknowledgementRequired as error:
        retry_arguments = [parsed.action, "network"]
        if parsed.action == "rollback":
            retry_arguments.append(parsed.revision)
        _print_risk_warning(error.risk, retry_arguments, refused=True)
        return 1
    except (
        ConfigurationError,
        HistoryError,
        NetworkdApplyError,
        PrefixDelegationError,
        StateStoreError,
        RuntimeVerificationError,
        LockUnavailableError,
        DesiredStateChangedError,
        EditorFailedError,
        ValueError,
        OSError,
    ) as error:
        print(f"Error: {error}", file=sys.stderr)
        for note in getattr(error, "__notes__", []):
            print(note, file=sys.stderr)
        return 1
    except KeyboardInterrupt as error:
        print("Interrupted.", file=sys.stderr)
        for note in getattr(error, "__notes__", []):
            print(note, file=sys.stderr)
        return 1
    except SystemExit as error:
        for note in getattr(error, "__notes__", []):
            print(note, file=sys.stderr)
        raise
    return 0


def _print_risk_warning(
    risk: NetworkApplyRisk, command: list[str], *, refused: bool = False
) -> None:
    print("Potentially disruptive network changes detected:", file=sys.stderr)
    if refused:
        for operation in risk.operations:
            if operation.kind not in (
                TransitionOperationKind.RELOAD,
                TransitionOperationKind.VERIFY,
            ):
                print(
                    f"  {operation.kind.value.upper()} {operation.device_id} "
                    f"({operation.device_name}): {operation.detail}",
                    file=sys.stderr,
                )
    for mtu_change in risk.mtu_changes:
        before = mtu_change.before if mtu_change.before is not None else "unspecified"
        after = mtu_change.after if mtu_change.after is not None else "unspecified"
        print(
            f"  Device {mtu_change.device_id} ({mtu_change.device_name}) MTU "
            f"{before} -> {after}",
            file=sys.stderr,
        )
    if any(change.service for change in risk.artifacts):
        print(
            "  Service identity, allocation or unit changes can interrupt IPv6 "
            "and cause renumbering.",
            file=sys.stderr,
        )
    for change in risk.artifacts:
        if change.before is None:
            print(f"  Add {change.filename}", file=sys.stderr)
        elif change.after is None:
            print(f"  Remove {change.filename}", file=sys.stderr)
        else:
            print(f"  Update {change.filename}", file=sys.stderr)
            delta = difflib.unified_diff(
                change.before.splitlines(), change.after.splitlines(), n=0, lineterm=""
            )
            # Service artifacts include program text; show only the first lines.
            shown = islice(delta, 2, 22 if change.service else None)
            for line in shown:
                if not line.startswith("@@"):
                    print(f"    {line}", file=sys.stderr)
            if change.service and next(delta, None) is not None:
                print("    ... (further changes not shown)", file=sys.stderr)
    for item in risk.drift:
        print(f"  Artifact drift: {item.kind.value} {item.filename}", file=sys.stderr)
    _print_mtu_release_warnings(risk)
    _print_physical_changes(risk)
    _print_notices(risk)
    _print_advisories(risk)
    retry = shlex.join(["kavernis", *command, "--confirm"])
    print(
        "\nWARNING: These changes may interrupt connectivity and cause a loss of "
        f"remote access.\n\nTo proceed, run:\n\n  {retry}",
        file=sys.stderr,
    )
    if refused:
        print("\nNo changes applied.", file=sys.stderr)


NOTICE_TEXT = {
    NetworkNotice.ROUTER_ADVERTISEMENT_EXPOSURE: (
        "NOTICE: Router Advertisements can configure addresses, routers and DNS on "
        "LAN clients. With IPv6 forwarding enabled, global addresses can be "
        "reachable from external networks. Kavernis leaves packet filtering to "
        "the administrator."
    ),
    NetworkNotice.DELEGATED_PREFIX_EXPOSURE: (
        "NOTICE: DHCPv6 prefix delegation gives the delegated LANs globally "
        "routable IPv6 prefixes. Without a filtering policy suited to your network, "
        "devices on those LANs can be reachable from external networks. Kavernis "
        "does not configure packet filtering for them yet; the configuration is "
        "not blocked."
    ),
}


def _print_notices(risk: NetworkApplyRisk) -> None:
    for notice in risk.notices:
        print(f"\n{NOTICE_TEXT[notice]}", file=sys.stderr)


def _report_risk(risk: NetworkApplyRisk) -> None:
    """Advice shown when an acknowledged or unchanged operation proceeds."""
    _print_notices(risk)
    _print_mtu_release_warnings(risk)
    _print_physical_changes(risk)
    _print_advisories(risk)


def _print_advisories(risk: NetworkApplyRisk) -> None:
    for advisory in risk.advisories:
        print(f"\nNOTICE: {advisory}.", file=sys.stderr)


def _show(value: Value, missing: str = "unknown") -> str:
    if value is None:
        return missing
    if isinstance(value, bool):
        return "true" if value else "false"
    return str(value)


def _print_physical_changes(risk: NetworkApplyRisk) -> None:
    for change in risk.physical_changes:
        before = _show(change.before, "omitted")
        after = _show(change.after, "omitted")
        print(
            f"  Device {change.device_id} ({change.device_name}) "
            f"{change.property} {before} -> {after}",
            file=sys.stderr,
        )
        if change.affected:
            print(f"    Affects {', '.join(change.affected)}", file=sys.stderr)
    if any(change.property == "enabled" for change in risk.physical_changes):
        print(
            "  Networkd reconfiguration changes administrative state immediately.",
            file=sys.stderr,
        )
    if any(change.filename.endswith(".link") for change in risk.artifacts):
        print(
            "  .link changes take effect at device initialization. "
            f"{ACTIVATION_ACTION}. "
            "Released properties may retain their current values.",
            file=sys.stderr,
        )


def _print_mtu_release_warnings(risk: NetworkApplyRisk) -> None:
    for change in risk.mtu_changes:
        if change.after is None:
            print(
                f"WARNING: Removing the explicit MTU on {change.device_name} may "
                "leave its current MTU active until reinitialization or reboot. "
                "Afterwards the kernel, driver, VLAN parent or bridge membership "
                "may determine a different MTU.",
                file=sys.stderr,
            )


def _print_activation_summary(
    candidate: NetworkCandidate, warnings: Sequence[str]
) -> None:
    print(
        "Networkd activation and required static runtime verified. "
        "Use status network for link and lease observations."
    )
    if candidate.delegation is not None:
        print("DHCPv6-PD client activated. Use status network for lease and RA state.")
    if RA_UNIT in candidate.services:
        print("radvd activated. Use status network for effective RA configuration.")
    for warning in warnings:
        print(f"Warning: {warning}", file=sys.stderr)


def _print_delegation(delegation: ResolvedDelegation) -> None:
    print("DHCPv6 Prefix Delegation")
    print(
        f"  WAN {delegation.upstream} ({delegation.device}), "
        f"DUID policy {delegation.duid.value}"
    )
    print(
        "  WAN address request: "
        + ("prefix only" if delegation.prefix_only else "IA_NA and IA_PD")
    )
    for association in delegation.associations:
        hint = (
            f"/{association.requested_prefix_length}"
            if association.requested_prefix_length is not None
            else "none"
        )
        print(f"  IA_PD {association.iaid}, prefix hint {hint}")
        for subnet in association.subnets:
            advertise = "on" if subnet.router_advertisements else "off"
            print(
                f"    {subnet.interface} ({subnet.device}), SLA ID {subnet.sla_id}, "
                f"/{subnet.prefix_length}, suffix {subnet.suffix}, RA {advertise}"
            )
    print("  Delegated prefixes and lifetimes are learned from the ISP.")


def _print_candidate(
    candidate: NetworkCandidate,
    transition: NetworkTransitionPlan | None = None,
) -> None:
    """Render a deterministic, reviewable plan to standard output."""
    if transition is not None:
        print("Network transition plan:")
        if transition.operations:
            for operation in transition.operations:
                print(
                    f"  {operation.kind.value.upper()} {operation.device_id} "
                    f"({operation.device_name}): {operation.detail}"
                )
        else:
            print("  RELOAD networkd artifacts and L3 configuration")
        print()
        mode = (
            "LIVE STRUCTURAL RECONFIGURATION"
            if transition.has_structural_operations
            else "NETWORKD RELOAD"
        )
        print(f"Apply mode: {mode}")
        print("Reboot required: no")
        if transition.has_structural_operations:
            affected = sorted(
                {
                    operation.device_name
                    for operation in transition.operations
                    if operation.kind.value
                    in {"detach", "delete", "create", "attach", "update"}
                }
            )
            print(f"Affected kernel interfaces: {', '.join(affected)}")
            print("Connectivity impact: affected interfaces may interrupt traffic.")
        print()
    if candidate.delegation is not None:
        _print_delegation(candidate.delegation)
    if candidate.services:
        print("  Native artifacts " + ", ".join(sorted(candidate.services)))
        print()
        for filename, content in sorted(candidate.service_review.items()):
            print(f"--- {filename}")
            print(content)
    for index, (filename, content) in enumerate(sorted(candidate.files.items())):
        if index:
            print()
        print(f"--- {filename}")
        print(content, end="")


def _editor_command() -> list[str]:
    """Select a conventional editor command without using a shell."""
    configured = os.environ.get("VISUAL") or os.environ.get("EDITOR") or "nano"
    command = shlex.split(configured)
    if not command:
        raise ValueError("VISUAL or EDITOR does not contain an editor command")
    return command


def _invoke_editor(path: Path) -> int:
    """Run the selected editor on a controlled temporary YAML file."""
    try:
        completed = subprocess.run([*_editor_command(), str(path)], check=False)
    except OSError as error:
        raise EditorFailedError(f"cannot start editor: {error}") from error
    return completed.returncode


def _retry_invalid_edit(error: ConfigurationError) -> bool:
    """Offer the CLI's visudo-like retry/abort choice after validation fails."""
    print(f"Configuration is invalid:\n\n{error}\n", file=sys.stderr)
    while True:
        try:
            choice = input("What now? (e) edit again, (x) exit without saving [e]: ")
        except EOFError:
            return False
        choice = choice.strip().lower()
        if choice in ("", "e", "edit"):
            return True
        if choice in ("x", "exit"):
            return False
        print("Please choose 'e' or 'x'.", file=sys.stderr)


def _state_service() -> NetworkStateService:
    """Construct dependencies at the CLI composition boundary."""
    return NetworkStateService(
        NetworkStatePaths(
            interfaces_path=Path(INTERFACES_PATH),
            devices_path=Path(DEVICES_PATH),
            routing_path=Path(ROUTING_PATH),
            history_path=Path(HISTORY_PATH),
            database_path=Path(STATE_DATABASE_PATH),
            networkd_path=Path(NETWORKD_PATH),
            lock_path=Path(STATE_LOCK_PATH),
        )
    )


def _print_status(status: NetworkStatus) -> None:
    """Print Kavernis concepts rather than state-store implementation details."""
    print(f"Network configuration: {status.kind.value}")
    print(f"Desired revision: {status.desired_revision or 'unrecorded desired state'}")
    print(f"Last successful revision: {status.applied_revision or 'none'}")
    if status.last_outcome is not None:
        outcome = status.last_outcome
        outcome_text = (
            "failed" if outcome.kind is ApplyOutcomeKind.FAILURE else "success"
        )
        print(f"Last apply: {outcome_text}")
        print(f"Operation: {outcome.operation.value}")
        print(f"Last operation at: {outcome.recorded_at.isoformat()}")
        if outcome.revision is not None:
            print(f"Last operation revision: {outcome.revision}")
        if outcome.kind is ApplyOutcomeKind.FAILURE and outcome.message is not None:
            print(f"Failure: {outcome.message}")
    for item in status.drift:
        print(f"Drift: {item.kind.value} {item.filename}")
    _print_runtime(status)
    _print_ra_status(status)
    print("DHCPv6 Prefix Delegation")
    if status.delegation is None:
        print("  Unconfigured in the applied revision")
        return
    pd = status.delegation
    print(f"  WAN {pd.upstream} ({pd.device}), DUID policy {pd.duid}: {pd.state}")
    for component in pd.components:
        print(f"  {component}")
    print(f"  Router advertisements: {pd.ra}")
    for association in pd.associations:
        print(f"  IA_PD {association.iaid}: {association.state}")
        for prefix in association.prefixes:
            print(f"    {prefix}")
        for allocation in association.allocations:
            print(f"    {allocation}")
        for issue in association.issues:
            print(f"    {issue}")
    for note in pd.notes:
        print(f"  Note: {note}")
    if pd.verified:
        print("  Verified by this report: " + "; ".join(pd.verified))
    if pd.assumed:
        print("  Not verified (presumed): " + "; ".join(pd.assumed))


def _print_ra_status(status: NetworkStatus) -> None:
    print("IPv6 Router Advertisements")
    if not status.advertisements:
        print("  Unconfigured in the applied revision")
    if status.ra_pending:
        print("  Pending desired policy " + ", ".join(status.ra_pending))
    for item in status.advertisements:
        print(f"  {item.interface} ({item.device}), enabled in applied policy")
        print(f"    radvd {item.service}, {item.state}")
        lifetime = (
            "unknown" if item.router_lifetime is None else f"{item.router_lifetime}s"
        )
        print(f"    Default router {item.router_policy}, effective lifetime {lifetime}")
        for prefix in item.prefixes:
            flags = f"L={int(prefix.on_link)}, A={int(prefix.autonomous)}"
            phase = "supplied" if prefix.supplied else "pending observation"
            print(
                f"    {prefix.network} ({prefix.source}, {flags}, {phase}), "
                f"preferred {prefix.preferred}s, valid {prefix.valid}s"
            )
        if item.dns.servers or item.dns.search_domains:
            dns = "supplied" if item.dns_supplied else "pending observation"
            if item.dns.servers:
                print(f"    RDNSS ({dns}) " + ", ".join(map(str, item.dns.servers)))
            if item.dns.search_domains:
                print(f"    DNSSL ({dns}) " + ", ".join(item.dns.search_domains))
        for warning in item.warnings:
            print(f"    Warning: {warning}")


def _print_runtime(status: NetworkStatus) -> None:
    administrative = {True: "UP", False: "DOWN", None: "unknown"}
    carrier = {True: "detected", False: "not detected", None: "unknown"}
    if status.observation_error:
        print(f"Link runtime unavailable: {status.observation_error}")
    for physical, title in (
        (True, "Physical interfaces"),
        (False, "Virtual interfaces"),
    ):
        devices = [
            item
            for item in status.devices
            if (item.kind is DeviceKind.PHYSICAL) == physical
        ]
        if not devices:
            continue
        print(title)
        for item in devices:
            print(f"  {item.display_name or item.id} ({item.name}) [{item.kind.value}]")
            link = item.observed
            if link is None:
                print("    Device unavailable")
            else:
                print(f"    Administrative: {administrative[link.admin_up]}")
                print(f"    Carrier: {carrier[link.carrier]}")
                print(f"    Kernel operstate: {_show(link.kernel_operstate)}")
                print(
                    f"    Networkd operational/setup: {_show(link.networkd_operstate)}"
                    f"/{_show(link.setup_state)}"
                )
                print(f"    MAC: {_show(link.mac_address)}  MTU: {_show(link.mtu)}")
                if physical:
                    speed = link.ethernet.speed if link.carrier else None
                    speed_text = "unknown" if speed is None else f"{speed} Mb/s"
                    print(f"    Permanent MAC: {_show(link.ethernet.permanent_mac)}")
                    print(
                        f"    Link speed: {speed_text}  "
                        f"Duplex: {_show(link.ethernet.duplex)}"
                    )
                    print(
                        f"    Autonegotiation: {_show(link.ethernet.autonegotiation)}"
                    )
                    print(f"    Wake-on-LAN flags: {_show(link.ethernet.wake_modes)}")
                    print(f"    Driver: {_show(link.driver)}")
                    print(f"    Selected .link: {_show(link.link_file)}")
                stats = link.statistics
                print(
                    f"    RX: {_show(stats.rx_bytes)} bytes, "
                    f"{_show(stats.rx_packets)} packets, "
                    f"{_show(stats.rx_errors)} errors, "
                    f"{_show(stats.rx_dropped)} dropped"
                )
                print(
                    f"    TX: {_show(stats.tx_bytes)} bytes, "
                    f"{_show(stats.tx_packets)} packets, "
                    f"{_show(stats.tx_errors)} errors, "
                    f"{_show(stats.tx_dropped)} dropped"
                )
            if item.installed_link:
                print(f"    Applied .link: {item.installed_link}")
            if item.detail:
                print(f"    .link: {item.detail}")
            for note in item.notes:
                print(f"    Note: {note}")
            if item.activation is LinkSettingState.PENDING_ACTIVATION:
                print(f"    {ACTIVATION_ACTION}.")
            for setting in item.settings:
                print(
                    f"    {setting.property}: "
                    f"desired {_show(setting.desired, 'omitted')}, "
                    f"applied {_show(setting.applied, 'omitted')}, "
                    f"observed {_show(setting.observed)} ({setting.state.value})"
                )


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
