"""NetBox Custom Script: Render Kea DHCPv4 subnets/reservations and commit to GitHub.

Designed to be stored in a Git-backed NetBox Data Source and triggered by a
NetBox Event Rule on IPAM (Prefix, IPRange, IPAddress) or Interface changes.

Prefix custom fields used:
    dhcp_enabled      (Boolean)     Only prefixes with dhcp_enabled=True are exported
    gateway_ip        (Object: IP)  DHCP Option 3 (routers); falls back to first host IP
    dhcp_dns_servers  (Text)        DHCP Option 6 (domain-name-servers)
    dhcp_domain_name  (Text)        DHCP Option 15 (domain-name)
    dhcp_lease_time   (Integer)     Kea valid-lifetime in seconds
    dhcp_next_server  (Text)        DHCP Option 66 (tftp-server-name) + next-server if IPv4
    dhcp_filename     (Text)        DHCP Option 67 (boot-file-name)

IP Range handling:
    status="active"                 Exported as dynamic DHCP pools

IP Address custom fields used (only IPs with status="reserved" become reservations):
    dhcp_mac_address  (Text)        Fallback MAC if IP is not bound to an interface
    dhcp_next_server  (Text)        Per-reservation Option 66 (tftp-server-name) + next-server if IPv4
    dhcp_filename     (Text)        Per-reservation Option 67 (boot-file-name)

All script settings can be configured via `rqworker` environment variables
(recommended for production tokens) or overridden in the NetBox UI / Event Rule
Action Data.

Environment variables (all have matching UI fields):
    GITHUB_REPO         "owner/repo" (e.g. "acme-net/kea-dhcp-configs")
    GITHUB_TOKEN        GitHub PAT (Contents: Read and write)
    GITHUB_API_URL      Default: https://api.github.com (set for GitHub Enterprise)
    GITHUB_BRANCH       Target branch (default: main)
    GITHUB_FILE_PATH    Repo path (default: kea-dhcp4-subnets.json)
    GITHUB_INSECURE     Set to "true" to skip TLS verification (self-signed GHE certs)
    NETBOX_KEA_TAG      Filter active IPv4 prefixes by tag slug
    NETBOX_KEA_SITE     Filter active IPv4 prefixes by site slug
    KEA_DEFAULT_DNS     Comma-separated default DNS servers
    KEA_DEFAULT_DOMAIN  Default DNS search domain
    KEA_VALID_LIFETIME  Default lease lifetime in seconds (default: 86400)
"""

from __future__ import annotations

import base64
import ipaddress
import json
import os
import ssl
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

from extras.scripts import BooleanVar, IntegerVar, Script, StringVar
from ipam.models import IPAddress, IPRange, Prefix


def normalize_mac(mac: Any) -> str | None:
    if not mac:
        return None
    cleaned = str(mac).strip().lower().replace("-", ":").replace(".", "")
    if ":" not in cleaned and len(cleaned) == 12:
        cleaned = ":".join(cleaned[i : i + 2] for i in range(0, 12, 2))
    parts = cleaned.split(":")
    if len(parts) != 6 or any(len(p) != 2 for p in parts):
        return None
    try:
        int("".join(parts), 16)
    except ValueError:
        return None
    return ":".join(parts)


def is_valid_ipv4(value: str) -> bool:
    try:
        ipaddress.IPv4Address(value)
        return True
    except ipaddress.AddressValueError:
        return False


def get_ip_mac(ip_obj: IPAddress) -> str | None:
    cf = ip_obj.custom_field_data or {}
    cf_mac = normalize_mac(
        cf.get("dhcp_mac_address") or cf.get("mac_address") or cf.get("dhcp_mac")
    )
    if cf_mac:
        return cf_mac

    iface = ip_obj.assigned_object
    if iface is None:
        return None

    # NetBox >=4.2 uses primary_mac_address; older versions use mac_address.
    primary = getattr(iface, "primary_mac_address", None)
    if primary is not None:
        mac = normalize_mac(getattr(primary, "mac_address", None))
        if mac:
            return mac

    return normalize_mac(getattr(iface, "mac_address", None))


def get_ip_hostname(ip_obj: IPAddress) -> str | None:
    dns_name = (ip_obj.dns_name or "").strip()
    if dns_name:
        return dns_name.split(".")[0]
    iface = ip_obj.assigned_object
    if iface is not None:
        parent = getattr(iface, "device", None) or getattr(iface, "virtual_machine", None)
        if parent is not None and getattr(parent, "name", None):
            return parent.name.strip().replace(" ", "-")
    return None


def resolve_gateway_ip(p: Prefix, net: ipaddress.IPv4Network) -> str | None:
    """Resolve Prefix `gateway_ip` Object (IPAddress) custom field, or default to first host."""
    gw_val = (p.custom_field_data or {}).get("gateway_ip")
    if gw_val is not None:
        if isinstance(gw_val, IPAddress):
            return str(ipaddress.IPv4Interface(str(gw_val.address)).ip)
        if isinstance(gw_val, int) or (isinstance(gw_val, str) and gw_val.strip().isdigit()):
            ip_obj = IPAddress.objects.filter(pk=int(gw_val)).first()
            if ip_obj is not None:
                return str(ipaddress.IPv4Interface(str(ip_obj.address)).ip)
        elif isinstance(gw_val, str) and gw_val.strip():
            return str(ipaddress.IPv4Interface(gw_val.strip()).ip)

    if net.prefixlen <= 30:
        return str(next(net.hosts()))
    return None


def apply_pxe_options(target: dict[str, Any], cf: dict[str, Any], option_data: list[dict[str, Any]]) -> None:
    """Attach Option 66 (tftp-server-name) and Option 67 (boot-file-name) if set."""
    next_server = str(cf.get("dhcp_next_server") or "").strip()
    if next_server:
        option_data.append({"name": "tftp-server-name", "data": next_server})
        if is_valid_ipv4(next_server):
            target["next-server"] = next_server

    filename = str(cf.get("dhcp_filename") or "").strip()
    if filename:
        option_data.append({"name": "boot-file-name", "data": filename})


class ExportKeaToGitHub(Script):
    class Meta:
        name = "Export Kea DHCPv4 Config to GitHub"
        description = "Renders dhcp_enabled IPv4 prefixes, active IP range pools, and reserved IP reservations to Kea JSON."
        commit_default = True

    github_repo = StringVar(
        description="GitHub repo 'owner/repo' (defaults to env GITHUB_REPO)",
        required=False,
    )
    github_token = StringVar(
        description="GitHub PAT (defaults to env GITHUB_TOKEN; stored in plaintext if set in UI)",
        required=False,
    )
    github_api_url = StringVar(
        description="GitHub API base URL (defaults to env GITHUB_API_URL or https://api.github.com)",
        required=False,
    )
    github_branch = StringVar(
        description="Target branch (defaults to env GITHUB_BRANCH or main)",
        required=False,
    )
    github_file_path = StringVar(
        description="Repo file path (defaults to env GITHUB_FILE_PATH or kea-dhcp4-subnets.json)",
        required=False,
    )
    github_insecure = BooleanVar(
        description="Skip TLS verification for self-signed GitHub Enterprise certs (or env GITHUB_INSECURE)",
        default=False,
    )
    tag_filter = StringVar(
        description="Optional extra prefix tag slug filter (defaults to env NETBOX_KEA_TAG)",
        required=False,
    )
    site_filter = StringVar(
        description="Optional extra prefix site slug filter (defaults to env NETBOX_KEA_SITE)",
        required=False,
    )
    default_dns = StringVar(
        description="Fallback comma-separated DNS servers if dhcp_dns_servers is blank (or env KEA_DEFAULT_DNS)",
        required=False,
    )
    default_domain = StringVar(
        description="Fallback DNS search domain if dhcp_domain_name is blank (or env KEA_DEFAULT_DOMAIN)",
        required=False,
    )
    valid_lifetime = IntegerVar(
        description="Fallback lease lifetime in seconds if dhcp_lease_time is blank (or env KEA_VALID_LIFETIME / 86400)",
        required=False,
        min_value=60,
    )
    dry_run = BooleanVar(
        description="Render JSON in script output without committing to GitHub",
        default=False,
    )

    def build_subnets(
        self,
        tag: str | None,
        site: str | None,
        default_dns: list[str],
        default_domain: str | None,
        default_lifetime: int,
    ) -> list[dict[str, Any]]:
        prefix_qs = Prefix.objects.filter(prefix__family=4, status="active")
        if tag:
            prefix_qs = prefix_qs.filter(tags__slug=tag)
        if site:
            prefix_qs = prefix_qs.filter(site__slug=site)

        parsed_prefixes: list[tuple[ipaddress.IPv4Network, Prefix]] = []
        for p in prefix_qs.distinct():
            cf = p.custom_field_data or {}
            if not cf.get("dhcp_enabled"):
                continue
            net = ipaddress.IPv4Network(str(p.prefix), strict=False)
            parsed_prefixes.append((net, p))

        # Match reservations against most specific prefix first.
        parsed_prefixes.sort(key=lambda item: (-item[0].prefixlen, int(item[0].network_address)))

        active_ranges: list[tuple[ipaddress.IPv4Address, ipaddress.IPv4Address]] = []
        for r in IPRange.objects.filter(start_address__family=4, status="active"):
            start_ip = ipaddress.IPv4Interface(str(r.start_address)).ip
            end_ip = ipaddress.IPv4Interface(str(r.end_address)).ip
            if start_ip <= end_ip:
                active_ranges.append((start_ip, end_ip))

        reservations_by_prefix: dict[str, list[dict[str, Any]]] = {
            str(net): [] for net, _ in parsed_prefixes
        }
        seen_macs: dict[str, set[str]] = {str(net): set() for net, _ in parsed_prefixes}

        ip_qs = IPAddress.objects.filter(
            address__family=4,
            status="reserved",
        ).prefetch_related("assigned_object")

        for ip_obj in ip_qs:
            ip_addr = ipaddress.IPv4Interface(str(ip_obj.address)).ip
            target_net = next((net for net, _ in parsed_prefixes if ip_addr in net), None)
            if target_net is None:
                continue

            mac = get_ip_mac(ip_obj)
            if not mac:
                continue

            net_key = str(target_net)
            if mac in seen_macs[net_key]:
                self.log_warning(f"Duplicate MAC {mac} in {net_key}; skipping {ip_addr}")
                continue
            seen_macs[net_key].add(mac)

            entry: dict[str, Any] = {"hw-address": mac, "ip-address": str(ip_addr)}
            hostname = get_ip_hostname(ip_obj)
            if hostname:
                entry["hostname"] = hostname

            ip_cf = ip_obj.custom_field_data or {}
            res_options: list[dict[str, Any]] = []
            apply_pxe_options(entry, ip_cf, res_options)
            if res_options:
                entry["option-data"] = res_options

            reservations_by_prefix[net_key].append(entry)

        # Sort deterministically by network address for clean Git diffs.
        parsed_prefixes.sort(key=lambda item: (int(item[0].network_address), item[0].prefixlen))

        subnets: list[dict[str, Any]] = []
        for net, p in parsed_prefixes:
            net_key = str(net)
            cf = p.custom_field_data or {}

            pools = sorted(
                (
                    {"pool": f"{start_ip} - {end_ip}"}
                    for start_ip, end_ip in active_ranges
                    if start_ip in net and end_ip in net
                ),
                key=lambda item: item["pool"],
            )

            option_data: list[dict[str, Any]] = []
            gateway = resolve_gateway_ip(p, net)
            if gateway:
                option_data.append({"name": "routers", "data": gateway})

            dns_raw = cf.get("dhcp_dns_servers") or cf.get("dhcp_dns")
            if isinstance(dns_raw, str):
                dns = [s.strip() for s in dns_raw.split(",") if s.strip()]
            elif isinstance(dns_raw, list):
                dns = [str(s).strip() for s in dns_raw if str(s).strip()]
            else:
                dns = default_dns
            if dns:
                option_data.append({"name": "domain-name-servers", "data": ", ".join(dns)})

            domain = (cf.get("dhcp_domain_name") or cf.get("dhcp_domain") or default_domain or "").strip()
            if domain:
                option_data.append({"name": "domain-name", "data": domain})

            lease_time = cf.get("dhcp_lease_time") or cf.get("dhcp_valid_lifetime") or default_lifetime
            subnet_cfg: dict[str, Any] = {
                "id": int(p.pk),
                "subnet": net_key,
                "valid-lifetime": int(lease_time),
                "pools": pools,
                "reservations": sorted(
                    reservations_by_prefix[net_key],
                    key=lambda r: int(ipaddress.IPv4Address(r["ip-address"])),
                ),
            }

            apply_pxe_options(subnet_cfg, cf, option_data)
            if option_data:
                subnet_cfg["option-data"] = option_data

            subnets.append(subnet_cfg)

        return subnets

    def push_to_github(
        self,
        content: str,
        repo: str,
        token: str,
        api_base: str,
        branch: str,
        file_path: str,
        insecure: bool,
    ) -> str:
        ssl_ctx = None
        if insecure:
            ssl_ctx = ssl.create_default_context()
            ssl_ctx.check_hostname = False
            ssl_ctx.verify_mode = ssl.CERT_NONE

        encoded_path = urllib.parse.quote(file_path, safe="/")
        api_url = f"{api_base}/repos/{repo}/contents/{encoded_path}"
        headers = {
            "Authorization": f"Bearer {token}",
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": "netbox-kea-sync",
            "Content-Type": "application/json",
        }

        existing_sha: str | None = None
        get_url = f"{api_url}?ref={urllib.parse.quote(branch, safe='')}"
        get_req = urllib.request.Request(get_url, headers=headers)
        try:
            with urllib.request.urlopen(get_req, timeout=20, context=ssl_ctx) as resp:
                existing_meta = json.loads(resp.read().decode("utf-8"))
                existing_sha = existing_meta.get("sha")
                if existing_meta.get("content"):
                    existing_content = base64.b64decode(existing_meta["content"]).decode("utf-8")
                    if existing_content == content:
                        return "No changes detected; skipped GitHub commit."
        except urllib.error.HTTPError as exc:
            if exc.code != 404:
                raise RuntimeError(f"GitHub GET failed ({exc.code}): {exc.read().decode()}") from exc

        body: dict[str, Any] = {
            "message": "chore(kea): sync IPv4 subnets and reservations from NetBox",
            "content": base64.b64encode(content.encode("utf-8")).decode("ascii"),
            "branch": branch,
        }
        if existing_sha:
            body["sha"] = existing_sha

        put_req = urllib.request.Request(
            api_url,
            data=json.dumps(body).encode("utf-8"),
            headers=headers,
            method="PUT",
        )
        try:
            with urllib.request.urlopen(put_req, timeout=20, context=ssl_ctx) as resp:
                resp_data = json.loads(resp.read().decode("utf-8"))
                commit_sha = (resp_data.get("commit") or {}).get("sha", "")[:7]
                return f"Committed {file_path} to {repo}@{branch} ({commit_sha})."
        except urllib.error.HTTPError as exc:
            raise RuntimeError(f"GitHub PUT failed ({exc.code}): {exc.read().decode()}") from exc

    def run(self, data: dict[str, Any], commit: bool) -> str:
        tag = (data.get("tag_filter") or os.environ.get("NETBOX_KEA_TAG") or "").strip() or None
        site = (data.get("site_filter") or os.environ.get("NETBOX_KEA_SITE") or "").strip() or None

        dns_raw = (data.get("default_dns") or os.environ.get("KEA_DEFAULT_DNS") or "").strip()
        default_dns = [d.strip() for d in dns_raw.split(",") if d.strip()]
        default_domain = (
            (data.get("default_domain") or os.environ.get("KEA_DEFAULT_DOMAIN") or "").strip()
            or None
        )
        default_lifetime = int(
            data.get("valid_lifetime") or os.environ.get("KEA_VALID_LIFETIME") or "86400"
        )

        subnets = self.build_subnets(
            tag=tag,
            site=site,
            default_dns=default_dns,
            default_domain=default_domain,
            default_lifetime=default_lifetime,
        )
        rendered = json.dumps(subnets, indent=2) + "\n"

        if data.get("dry_run") or not commit:
            self.log_info(f"Dry run complete: {len(subnets)} subnets rendered.")
            return rendered

        repo = (data.get("github_repo") or os.environ.get("GITHUB_REPO") or "").strip().strip("/")
        token = (data.get("github_token") or os.environ.get("GITHUB_TOKEN") or "").strip()
        if not repo or not token:
            raise RuntimeError(
                "GITHUB_REPO and GITHUB_TOKEN must be provided in script inputs or rqworker environment."
            )

        api_base = (
            (data.get("github_api_url") or os.environ.get("GITHUB_API_URL") or "https://api.github.com")
            .strip()
            .rstrip("/")
        )
        branch = (data.get("github_branch") or os.environ.get("GITHUB_BRANCH") or "main").strip()
        file_path = (
            (data.get("github_file_path") or os.environ.get("GITHUB_FILE_PATH") or "kea-dhcp4-subnets.json")
            .strip()
            .lstrip("/")
        )
        insecure = bool(data.get("github_insecure")) or (
            os.environ.get("GITHUB_INSECURE", "").lower() in ("1", "true", "yes")
        )

        status_msg = self.push_to_github(
            content=rendered,
            repo=repo,
            token=token,
            api_base=api_base,
            branch=branch,
            file_path=file_path,
            insecure=insecure,
        )
        self.log_success(f"{status_msg} ({len(subnets)} subnets)")
        return rendered