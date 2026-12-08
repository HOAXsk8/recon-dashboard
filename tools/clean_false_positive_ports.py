#!/usr/bin/env python3
"""
Sanitizes false-positive port scan records and alerts in MongoDB:
1. Removes 'tcpwrapped' SYN-proxy phantom ports and unverified bare-TCP cloud hunt ports from `domains.systems`.
2. Removes corrupted empty (`services: []`) trailing scan entries that overwrote valid open-port baselines.
3. Synchronizes `infrastructure.subdomains[].open_ports` with the cleaned baseline.
4. Purges false-positive `port_scanner_changes` and unverified `cloud_devops_port_exposed` leads
   and cleans non-suppressed entries in `alert_fingerprints`.
"""

import argparse
import os
import urllib.parse
from collections import defaultdict
import pymongo


def load_env():
    env_file = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), ".env")
    if os.path.exists(env_file):
        with open(env_file, "r") as f:
            for line in f:
                line = line.strip()
                if line and not line.startswith("#") and "=" in line:
                    k, v = line.split("=", 1)
                    k = k.strip()
                    v = v.strip().strip("'\"")
                    if k not in os.environ:
                        os.environ[k] = v


def connect_db():
    load_env()
    mongo_password = os.getenv("MONGO_ROOT_PASSWORD")
    if not mongo_password:
        raise RuntimeError("MONGO_ROOT_PASSWORD is not set in environment or .env")
    pw = urllib.parse.quote_plus(mongo_password)
    mongo_host = os.getenv("MONGO_HOST", "localhost")
    client = pymongo.MongoClient(
        f"mongodb://admin:{pw}@{mongo_host}:27017/?authSource=admin",
        serverSelectionTimeoutMS=5000,
    )
    return client["recon_db"]


def is_phantom_service(svc: dict) -> bool:
    svc_name = (svc.get("service") or "").strip().lower()
    if svc_name in ("tcpwrapped", "filtered", "closed"):
        return True
    if svc.get("is_cloud_extra") and not svc.get("banner") and not svc.get("software"):
        return True
    return False


def main():
    parser = argparse.ArgumentParser(description="Clean false-positive port alerts and corrupted baselines.")
    parser.add_argument("--dry-run", action="store_true", help="Preview changes without modifying MongoDB")
    args = parser.parse_args()

    db = connect_db()
    domains_col = db["domains"]
    leads_col = db["leads"]
    fingerprints_col = db["alert_fingerprints"]

    domains_updated = 0
    phantom_services_removed = 0
    empty_drops_removed = 0

    for doc in domains_col.find({}, {"domain": 1, "systems": 1, "infrastructure.subdomains": 1, "history": 1}):
        systems = doc.get("systems") or []
        history = doc.get("history") or []
        subs = (doc.get("infrastructure") or {}).get("subdomains") or []

        modified = False
        by_target = defaultdict(list)
        for s in systems:
            t = s.get("target")
            if not t:
                continue
            orig_svcs = s.get("services") or []
            clean_svcs = [sv for sv in orig_svcs if not is_phantom_service(sv)]
            if len(clean_svcs) != len(orig_svcs):
                phantom_services_removed += (len(orig_svcs) - len(clean_svcs))
                modified = True
            new_s = dict(s)
            new_s["services"] = clean_svcs
            by_target[t].append(new_s)

        cleaned_systems = []
        latest_ports_by_target = {}
        for t, entries in by_target.items():
            has_non_empty = any(bool(e.get("services")) for e in entries)
            if has_non_empty:
                # Drop unconfirmed empty scans that wiped an active baseline
                filtered = [e for e in entries if e.get("services") or e.get("closure_confirmed") is True]
                if len(filtered) != len(entries):
                    empty_drops_removed += (len(entries) - len(filtered))
                    modified = True
                entries = filtered[-3:]
            else:
                if len(entries) > 2:
                    modified = True
                entries = entries[-2:]

            cleaned_systems.extend(entries)
            if entries:
                latest_ports_by_target[t] = [sv["port"] for sv in (entries[-1].get("services") or [])]

        # Sync subdomain open_ports if phantom ports were present
        updated_subs = []
        subs_modified = False
        for sub in subs:
            if isinstance(sub, dict) and sub.get("name") in latest_ports_by_target:
                expected_ports = latest_ports_by_target[sub["name"]]
                if sub.get("open_ports") != expected_ports:
                    sub = dict(sub)
                    sub["open_ports"] = expected_ports
                    subs_modified = True
                    modified = True
            updated_subs.append(sub)

        # Clean false port_opened / port_closed timeline drift events
        cleaned_history = [h for h in history if h.get("event_type") not in ("port_opened", "port_closed")]
        if len(cleaned_history) != len(history):
            modified = True

        if modified:
            domains_updated += 1
            if not args.dry_run:
                update_doc = {
                    "systems": cleaned_systems,
                    "history": cleaned_history,
                }
                if subs_modified:
                    update_doc["infrastructure.subdomains"] = updated_subs
                domains_col.update_one({"_id": doc["_id"]}, {"$set": update_doc})

    # Purge unverified cloud_devops_port_exposed leads (missing banner confirmation)
    cloud_fp_leads = list(leads_col.find({
        "alert_type": "cloud_devops_port_exposed",
        "$or": [
            {"details.banner": {"$exists": False}},
            {"details.banner": ""},
            {"details.banner": None},
        ]
    }, {"_id": 1, "fingerprint": 1}))

    # Purge historical unverified port_scanner_changes leads
    port_change_leads = list(leads_col.find(
        {"alert_type": "port_scanner_changes"},
        {"_id": 1, "fingerprint": 1}
    ))

    ids_to_delete = [x["_id"] for x in cloud_fp_leads] + [x["_id"] for x in port_change_leads]
    fps_to_clean = [x["fingerprint"] for x in (cloud_fp_leads + port_change_leads) if x.get("fingerprint")]

    deleted_leads = len(ids_to_delete)
    deleted_fps = 0

    if not args.dry_run and ids_to_delete:
        res = leads_col.delete_many({"_id": {"$in": ids_to_delete}})
        deleted_leads = res.deleted_count
        if fps_to_clean:
            fp_res = fingerprints_col.delete_many({
                "fingerprint": {"$in": fps_to_clean},
                "status": {"$ne": "suppressed"}
            })
            deleted_fps = fp_res.deleted_count

    mode = "DRY-RUN" if args.dry_run else "APPLIED"
    print(f"[{mode}] Port Sanitization Summary:")
    print(f"  Domains updated:                  {domains_updated}")
    print(f"  Phantom port records removed:     {phantom_services_removed}")
    print(f"  Corrupted empty scans removed:    {empty_drops_removed}")
    print(f"  Unverified cloud port leads:      {len(cloud_fp_leads)}")
    print(f"  False port-change leads removed:  {len(port_change_leads)}")
    print(f"  Total leads deleted:              {deleted_leads}")
    if not args.dry_run:
        print(f"  Active fingerprints reset:        {deleted_fps}")


if __name__ == "__main__":
    main()
