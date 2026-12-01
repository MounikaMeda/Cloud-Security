import os, json, hashlib, ipaddress, re, time
from datetime import datetime, timedelta, timezone
from dotenv import load_dotenv
from azure.identity import ClientSecretCredential
from azure.mgmt.network import NetworkManagementClient
from azure.mgmt.network.models import SecurityRule

load_dotenv()

RG = os.environ.get("AZURE_RESOURCE_GROUP", "rg-cloudel")
NSG = os.environ.get("AZURE_NSG_NAME", "nsg-cloudel")
DRY_RUN = os.environ.get("DRY_RUN", "false").lower() == "true"
PRIORITY_MIN, PRIORITY_MAX = 100, 1000      # caps us at ~900 IOC rules
LOG_FILE = "azure_audit.jsonl"
SNAP_DIR = "snapshots"
TS = "%Y-%m-%dT%H:%M:%SZ"

# Documentation ranges: safe to "block" in demos
DEMO_NETS = [ipaddress.ip_network(n) for n in
             ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")]
PROTOCOLS = {"ALL": "*", "TCP": "Tcp", "UDP": "Udp", "ICMP": "Icmp"}

_client = None
def client():
    global _client
    if _client is None:
        cred = ClientSecretCredential(
            tenant_id=os.environ["AZURE_TENANT_ID"],
            client_id=os.environ["AZURE_CLIENT_ID"],
            client_secret=os.environ["AZURE_CLIENT_SECRET"])
        _client = NetworkManagementClient(cred, os.environ["AZURE_SUBSCRIPTION_ID"])
    return _client

def now():
    return datetime.now(timezone.utc)

def check_safe(value):
    """Only public IPv4 addresses may be blocked."""
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        return False, "not an IP address (NSG can only block IPs)"
    if ip.version != 4:
        return False, "IPv6 not supported"
    if any(ip in n for n in DEMO_NETS):
        return True, "ok (documentation range)"
    if (ip.is_private or ip.is_loopback or ip.is_reserved or ip.is_multicast
            or ip.is_link_local or ip.is_unspecified):
        return False, "private/reserved address, refusing to block"
    protected = [p.strip() for p in os.environ.get("PROTECTED_IPS", "").split(",") if p.strip()]
    if value in protected:
        return False, "protected IP (e.g. your own), refusing to block"
    return True, "ok"

def parse_hours(d):
    if isinstance(d, (int, float)):
        return float(d)
    m = re.match(r"\s*(\d+(?:\.\d+)?)\s*(h|hr|hrs|hour|hours|d|day|days)?", str(d), re.I)
    if not m:
        raise ValueError(f"bad duration: {d}")
    n, unit = float(m.group(1)), (m.group(2) or "h").lower()
    return n * 24 if unit.startswith("d") else n

def rule_name(source, direction, protocol):
    h = hashlib.sha1(f"{source}|{direction}|{protocol}".encode()).hexdigest()[:8]
    return f"ioc-{h}"

def make_description(reason, expiry):
    tail = f" | exp={expiry.strftime(TS)}"
    return (reason[: 140 - len(tail)] + tail)       # NSG description max = 140 chars

def get_expiry(description):
    m = re.search(r"exp=(\S+)$", description or "")
    return datetime.strptime(m.group(1), TS).replace(tzinfo=timezone.utc) if m else None

def log_event(event):
    with open(LOG_FILE, "a") as f:
        f.write(json.dumps(event) + "\n")

def list_rules():
    out = []
    for r in client().security_rules.list(RG, NSG):
        if r.name.startswith("ioc-"):
            out.append({"name": r.name, "priority": r.priority,
                        "source": r.source_address_prefix if r.direction == "Inbound"
                                  else r.destination_address_prefix,
                        "direction": r.direction, "state": r.provisioning_state,
                        "expires": r.description.split("exp=")[-1] if r.description else None})
    return out

def free_priority():
    used = {r.priority for r in client().security_rules.list(RG, NSG)}
    for p in range(PRIORITY_MIN, PRIORITY_MAX + 1):
        if p not in used:
            return p
    raise RuntimeError("no free priority (rule cap reached)")

def delete_rule(name, reason="manual"):
    client().security_rules.begin_delete(RG, NSG, name).result()
    log_event({"cloud": "azure", "event": "deleted", "rule_name": name,
               "reason": reason, "time": now().strftime(TS)})

def expire_rules():
    """Delete every IOC rule whose expiry time has passed."""
    deleted = []
    for r in client().security_rules.list(RG, NSG):
        if r.name.startswith("ioc-"):
            exp = get_expiry(r.description)
            if exp and exp < now():
                delete_rule(r.name, reason="expired")
                deleted.append(r.name)
    return deleted

def apply_policy(policy, dry_run=None, fail_verify=False):
    """Policy: action, source, direction, protocol, duration, reason."""
    dry = DRY_RUN if dry_run is None else dry_run
    t0, started = time.time(), now()
    res = {"cloud": "azure", "source": policy.get("source"), "rule_name": None,
           "status": None, "detail": "", "dry_run": dry,
           "started_at": started.strftime(TS), "finished_at": None, "duration_ms": None}

    res["detected_at"] = policy.get("detected_at")

    def finish(status, detail):
        res.update(status=status, detail=detail,
                   finished_at=now().strftime(TS),
                   duration_ms=int((time.time() - t0) * 1000))
        log_event(res)
        return res

    # 1. Validate the policy
    action = str(policy.get("action", "")).upper()
    if action != "BLOCK":
        return finish("skipped", f"action '{action}' is not a block, nothing to enforce")
    source = str(policy.get("source", "")).strip()
    ok, why = check_safe(source)
    if not ok:
        return finish("rejected", why)
    direction = str(policy.get("direction", "INBOUND")).upper()
    proto = str(policy.get("protocol", "ALL")).upper()
    if direction not in ("INBOUND", "OUTBOUND") or proto not in PROTOCOLS:
        return finish("rejected", "bad direction or protocol")
    try:
        hours = parse_hours(policy.get("duration", "24 HOURS"))
    except ValueError as e:
        return finish("rejected", str(e))

    name = rule_name(source, direction, proto)
    expiry = started + timedelta(hours=hours)
    res["rule_name"] = name
    res["expires_at"] = expiry.strftime(TS)

    if dry:
        return finish("dry_run", f"would create {name}: deny {direction} {proto} {source}")

    try:
        # 2. Snapshot
        existing = list(client().security_rules.list(RG, NSG))
        os.makedirs(SNAP_DIR, exist_ok=True)
        with open(f"{SNAP_DIR}/{name}_{started.strftime('%H%M%S')}.json", "w") as f:
            json.dump([{"name": r.name, "priority": r.priority} for r in existing], f)
        if any(r.name == name for r in existing):
            return finish("already_exists", f"{name} is already in the NSG")

        # 3. Apply
        prio = free_priority()
        inbound = direction == "INBOUND"
        rule = SecurityRule(
            protocol=PROTOCOLS[proto], access="Deny", direction=direction.capitalize(),
            priority=prio,
            source_address_prefix=source if inbound else "*",
            destination_address_prefix="*" if inbound else source,
            source_port_range="*", destination_port_range="*",
            description=make_description(str(policy.get("reason", "")), expiry))
        client().security_rules.begin_create_or_update(RG, NSG, name, rule).result()
        res["priority"] = prio

        # 4. Verify
        got = client().security_rules.get(RG, NSG, name)
        verified = (got.provisioning_state == "Succeeded" and got.access == "Deny"
                    and (got.source_address_prefix if inbound else got.destination_address_prefix) == source)
        if fail_verify:
            verified = False                      # test hook to demo rollback
        if not verified:
            raise RuntimeError("verification failed")
        return finish("applied", f"deny {direction} {proto} {source} (priority {prio})")

    except Exception as e:
        # 5. Roll back on failure
        try:
            client().security_rules.begin_delete(RG, NSG, name).result()
            return finish("rolled_back", f"{e}; rule removed")
        except Exception as e2:
            return finish("failed", f"{e}; rollback also failed: {e2}")