"""NetBox Custom Script: Render Kea DHCPv4 subnets/reservations and commit to GitHub.

Designed to be stored in a Git-backed NetBox Data Source and triggered by a
NetBox Event Rule on IPAM (Prefix, IPRange, IPAddress) or Interface changes.

Required environment variables on the NetBox worker (rqworker):
    GITHUB_REPO         "owner/repo" (e.g. "acme-net/kea-dhcp-configs")
    GITHUB_TOKEN        GitHub PAT (Contents: Read and write)

Optional environment variables:
    GITHUB_API_URL      Default: https://api.github.com (set for GitHub Enterprise)
    GITHUB_BRANCH       Target branch (default: main)
    GITHUB_FILE_PATH    Repo path (default: kea-dhcp4-subnets.json)
    NETBOX_KEA_TAG      Filter active IPv4 prefixes by tag slug
    NETBOX_KEA_SITE     Filter active IPv4 prefixes by site slug
    KEA_DEFAULT_DNS     Comma-separated default DNS servers
    KEA_DEFAULT_DOMAIN  Default DNS search domain
    KEA_VALID_LIFETIME  Default lease lifetime in seconds (default: 86400)
    GITHUB_INSECURE     Set to "true" to skip TLS verification (self-signed GHE certs)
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

from extras.scripts import BooleanVar, Script, StringVar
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


def get_ip_mac(ip_obj: IPAddress) -> str | None:
    cf = ip_obj.custom_field_data or {}
    cf_mac = normalize_mac(cf.get("mac_address") or cf.get("dhcp_mac"))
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


class ExportKeaToGitHub(Script):
    class Meta:
        name = "Export Kea DHCPv4 Config to GitHub"
        description = "Renders active IPv4 prefixes, pools, and reservations to Kea JSON and commits to GitHub."
        commit_default = True

    tag_filter = StringVar(
        description="Optional prefix tag slug override (defaults to env NETBOX_KEA_TAG)",
        required=False,
    )
    site_filter = StringVar(
        description="Optional prefix site slug override (defaults to env NETBOX_KEA_SITE)",
        required=False,
    )
    dry_run = BooleanVar(
        description="Render JSON in script output without committing to GitHub",
        default=False,
    )

    def build_subnets(self, tag: str | None, site: str | None) -> list[dict[str, Any]]:
        prefix_qs = Prefix.objects.filter(prefix__family=4, status="active")
        if tag:
            prefix_qs = prefix_qs.filter(tags__slug=tag)
        if site:
            prefix_qs = prefix_qs.filter(site__slug=site)

        parsed_prefixes: list[tuple[ipaddress.IPv4Network, Prefix]] = []
        for p in prefix_qs.distinct():
            net = ipaddress.IPv4Network(str(p.prefix), strict=False)
            parsed_prefixes.append((net, p))

        # Match reservations against most specific prefix first.
        parsed_prefixes.sort(key=lambda item: (-item[0].prefixlen, int(item[0].network_address)))

        parsed_ranges: list[tuple[ipaddress.IPv4Address, ipaddress.IPv4Address]] = []
        for r in IPRange.objects.filter(start_address__family=4, status="active"):
            start_ip = ipaddress.IPv4Interface(str(r.start_address)).ip
            end_ip = ipaddress.IPv4Interface(str(r.end_address)).ip
            if start_ip <= end_ip:
                parsed_ranges.append((start_ip, end_ip))

        reservations_by_prefix: dict[str, list[dict[str, Any]]] = {
            str(net): [] for net, _ in parsed_prefixes
        }
        seen_macs: dict[str, set[str]] = {str(net): set() for net, _ in parsed_prefixes}

        ip_qs = IPAddress.objects.filter(
            address__family=4,
            status__in=["active", "dhcp", "reserved"],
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
            reservations_by_prefix[net_key].append(entry)

        # Sort deterministically by network address for clean Git diffs.
        parsed_prefixes.sort(key=lambda item: (int(item[0].network_address), item[0].prefixlen))

        default_dns = [
            d.strip() for d in os.environ.get("KEA_DEFAULT_DNS", "").split(",") if d.strip()
        ]
        default_domain = os.environ.get("KEA_DEFAULT_DOMAIN")
        default_lifetime = int(os.environ.get("KEA_VALID_LIFETIME", "86400"))

        subnets: list[dict[str, Any]] = []
        for net, p in parsed_prefixes:
            net_key = str(net)
            cf = p.custom_field_data or {}

            pools = sorted(
                (
                    {"pool": f"{start_ip} - {end_ip}"}
                    for start_ip, end_ip in parsed_ranges
                    if start_ip in net and end_ip in net
                ),
                key=lambda item: item["pool"],
            )

            option_data: list[dict[str, Any]] = []
            gateway = cf.get("dhcp_gateway") or cf.get("gateway")
            if not gateway and net.prefixlen <= 30:
                gateway = str(next(net.hosts()))
            if gateway:
                option_data.append({"name": "routers", "data": str(gateway)})

            dns = cf.get("dhcp_dns") or default_dns
            if isinstance(dns, str):
                dns = [s.strip() for s in dns.split(",") if s.strip()]
            if dns:
                option_data.append({"name": "domain-name-servers", "data": ", ".join(dns)})

            domain = cf.get("dhcp_domain") or default_domain
            if domain:
                option_data.append({"name": "domain-name", "data": str(domain)})

            subnet_cfg: dict[str, Any] = {
                "id": int(p.pk),
                "subnet": net_key,
                "valid-lifetime": int(cf.get("dhcp_valid_lifetime") or default_lifetime),
                "pools": pools,
                "reservations": sorted(
                    reservations_by_prefix[net_key],
                    key=lambda r: int(ipaddress.IPv4Address(r["ip-address"])),
                ),
            }
            if option_data:
                subnet_cfg["option-data"] = option_data
            subnets.append(subnet_cfg)

        return subnets

    def push_to_github(self, content: str) -> str:
        api_base = os.environ.get("GITHUB_API_URL", "https://api.github.com").rstrip("/")
        repo = os.environ["GITHUB_REPO"].strip("/")
        token = os.environ["GITHUB_TOKEN"]
        branch = os.environ.get("GITHUB_BRANCH", "main")
        file_path = os.environ.get("GITHUB_FILE_PATH", "kea-dhcp4-subnets.json").lstrip("/")

        ssl_ctx = None
        if os.environ.get("GITHUB_INSECURE", "").lower() in ("1", "true", "yes"):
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

        subnets = self.build_subnets(tag=tag, site=site)
        rendered = json.dumps(subnets, indent=2) + "\n"

        if data.get("dry_run") or not commit:
            self.log_info(f"Dry run complete: {len(subnets)} subnets rendered.")
            return rendered

        status_msg = self.push_to_github(rendered)
        self.log_success(f"{status_msg} ({len(subnets)} subnets)")
        return rendered
