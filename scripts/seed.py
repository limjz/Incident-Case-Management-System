"""Load synthetic users and incidents. Safe to run twice.

Exactly one account per role: admin, manager, ir.lead, l1.analyst. More are made through
the admin page. Most cases wait in the two pools, so the demo starts with work to pick up.

Connects as the owner account. Every seeded user gets SEED_USER_PASSWORD (argon2-hashed).
All data is fake: example.com emails, documentation IP ranges only.
"""
import random
from datetime import timedelta

import psycopg
from argon2 import PasswordHasher
from faker import Faker
from psycopg.types.json import Jsonb

from scripts._env import load_env_file, owner_conninfo, require

USERS = [
    ("admin", "admin"),
    ("manager", "manager"),
    ("ir.lead", "ir_lead"),
    ("l1.analyst", "l1_analyst"),
]
SEVERITIES = ["low", "medium", "high", "critical"]
CATEGORIES = ["phishing", "malware", "unauthorised access", "data leak",
              "denial of service", "policy violation", "lost device"]
# (status, how many, who holds it). "pool": nobody yet. "l1": picked up by l1.analyst.
# "ir": owned by ir.lead. The false positives: one ended by L1 (low), one by the IR lead (high).
PLAN = [
    ("new", 20, "pool"),             # the L1 pool
    ("new", 2, "l1"),
    ("triaged", 4, "l1"),
    ("escalated", 5, "pool"),        # the IR pool
    ("investigating", 3, "ir"),
    ("resolved", 1, "ir"),           # ready for the demo of close
    ("closed", 5, "ir"),
    ("false_positive", 1, "l1"),
    ("false_positive", 1, "ir"),
    ("new", 1, "deleted"),           # a duplicate report, soft-deleted by the IR lead
]


def doc_ip(rng: random.Random) -> str:
    return f"{rng.choice(['192.0.2', '198.51.100'])}.{rng.randint(1, 254)}"


def seed_users(conn, fake: Faker, password_hash: str) -> dict[str, int]:
    for username, role in USERS:
        conn.execute(
            """INSERT INTO users (username, email, password_hash, display_name, role)
               VALUES (%s, %s, %s, %s, %s)
               ON CONFLICT (username) DO NOTHING""",
            (username, f"{username}@example.com", password_hash, fake.name(), role),
        )
    rows = conn.execute("SELECT username, id FROM users WHERE username = ANY(%s)",
                        ([u for u, _ in USERS],)).fetchall()
    return dict(rows)


def seed_incidents(conn, fake: Faker, rng: random.Random, ids: dict[str, int]) -> int:
    analyst, lead = ids["l1.analyst"], ids["ir.lead"]
    count = 0
    for status, how_many, holder in PLAN:
        for _ in range(how_many):
            count += 1
            add_incident(conn, fake, rng, status, holder, count, analyst, lead)
    return count


def add_incident(conn, fake: Faker, rng: random.Random, status: str, holder: str, n: int,
                 analyst: int, lead: int) -> None:
    escalated = status in ("escalated", "investigating", "resolved", "closed") or (
        status == "false_positive" and holder == "ir")
    ended = status in ("resolved", "closed", "false_positive")
    if status == "false_positive":       # L1 may end only Low and Medium cases
        severity = "high" if holder == "ir" else "low"
    else:
        severity = SEVERITIES[n % len(SEVERITIES)]
    category = rng.choice(CATEGORIES)
    picked = escalated or holder == "l1"
    owner = lead if escalated and status != "escalated" else None
    deleted = holder == "deleted"

    handoff = (f"Handoff: {category} on host ws-{rng.randint(100, 999)}, "
               f"source {doc_ip(rng)}. {fake.sentence()}") if escalated else None
    outcome = None
    if status == "false_positive":
        outcome = f"False positive: expected activity from {doc_ip(rng)}. {fake.sentence()}"
    elif ended:
        outcome = f"Contained and fixed: blocked {doc_ip(rng)}. {fake.sentence()}"

    age_hours = rng.randint(72, 60 * 24)             # every later time stays in the past
    escalated_after = rng.randint(1, 12)
    resolved_after = escalated_after + rng.randint(1, 48)

    row = conn.execute(
        """INSERT INTO incidents (title, description, severity, category, personal_data_involved,
                                  status, reported_by, picked_up_by, assigned_to, handoff_note,
                                  resolution_summary, resolved_by,
                                  reported_at, escalated_at, resolved_at, updated_at, deleted_at)
           SELECT %(title)s, %(description)s, %(severity)s, %(category)s, %(personal)s,
                  %(status)s, %(reporter)s, %(analyst)s, %(owner)s, %(handoff)s, %(outcome)s, %(resolver)s,
                  t.reported, t.escalated, t.resolved,
                  coalesce(t.resolved, t.escalated, t.reported),
                  CASE WHEN %(deleted)s THEN now() END
             FROM (SELECT r.reported,
                          r.reported + make_interval(hours => %(escalated_after)s::int) AS escalated,
                          r.reported + make_interval(hours => %(resolved_after)s::int) AS resolved
                     FROM (SELECT now() - make_interval(hours => %(age)s) AS reported) r) t
        RETURNING id, incident_code, reported_at""",
        {
            "title": f"{category.capitalize()} alert from {doc_ip(rng)}",
            "description": f"{fake.paragraph(nb_sentences=3)} Seen from {doc_ip(rng)} to {doc_ip(rng)}.",
            "severity": severity, "category": category if picked else None,
            "personal": category == "data leak" and picked,
            "status": status, "reporter": analyst,       # only L1 reports incidents
            "analyst": analyst if picked else None, "owner": owner, "handoff": handoff,
            "outcome": outcome, "resolver": (owner or analyst) if ended else None,
            "age": age_hours, "escalated_after": escalated_after if escalated else None,
            "resolved_after": resolved_after if ended else None, "deleted": deleted,
        },
    ).fetchone()
    incident_id, code, reported_at = row

    # Notes only on cases someone worked on. Nobody has touched a case in a pool yet,
    # apart from the L1 work and handoff on an escalated one.
    # Times follow the real order: L1 notes before the escalation, IR notes after it.
    # rls.sql relies on that order to decide which notes an IR lead sees after a return.
    authors = [analyst, owner] if owner else [analyst]
    for _ in range(rng.randint(1, 3) if picked else 0):
        author = rng.choice(authors)
        after_hours = (rng.randint(escalated_after + 1, resolved_after if ended else escalated_after + 24)
                       if author == owner else rng.uniform(0, escalated_after if escalated else 48))
        conn.execute(
            "INSERT INTO incident_notes (incident_id, author_id, body, created_at) VALUES (%s, %s, %s, %s)",
            (incident_id, author, fake.sentence(nb_words=12), reported_at + timedelta(hours=after_hours)),
        )
    # High and critical cases need evidence before they are escalated. Some others have it too.
    if escalated and (severity in ("high", "critical") or n % 3 == 0):
        log_lines = "\n".join(
            f"{doc_ip(rng)} -> {doc_ip(rng)} {rng.choice(['ALLOW', 'BLOCK'])} tcp/{rng.randint(1, 65535)}"
            for _ in range(rng.randint(5, 40)))
        conn.execute(
            """INSERT INTO evidence (incident_id, filename, description, content, added_by, added_at)
               VALUES (%s, %s, %s, %s, %s, %s)""",
            (incident_id, fake.file_name(extension="log"), "Synthetic firewall log extract",
             log_lines.encode(), analyst, reported_at + timedelta(hours=rng.uniform(0, escalated_after))),
        )
    if deleted:      # the app's deletes are recorded by the database, so this one is too
        conn.execute(
            """INSERT INTO audit_log (actor_id, actor_role, action, target_type, target_id, outcome, detail)
               VALUES (%s, 'ir_lead', 'incident.soft_delete', 'incident', %s, 'allowed', %s)""",
            (lead, incident_id,
             Jsonb({"incident_code": code, "reason": "Duplicate of another case (seed data)"})),
        )


def main() -> None:
    load_env_file()
    seed_password = require("SEED_USER_PASSWORD")
    fake = Faker("en_US")
    Faker.seed(6344)
    rng = random.Random(6344)

    with psycopg.connect(**owner_conninfo()) as conn:
        ids = seed_users(conn, fake, PasswordHasher().hash(seed_password))
        print(f"Users: {len(ids)} seeded accounts present")
        if conn.execute("SELECT count(*) FROM incidents").fetchone()[0]:
            print("Incidents already present, skipping incidents, notes and evidence")
        else:
            print(f"Incidents: created {seed_incidents(conn, fake, rng, ids)}")
    print("Done. Log in with a seeded username and SEED_USER_PASSWORD from your .env")


if __name__ == "__main__":
    main()
