"""Load synthetic users and incidents. Safe to run twice.

    python -m scripts.seed            laptops and tests: two or three accounts per role
    python -m scripts.seed --demo     the VM demo: exactly one account per role

Connects as the owner account. Every seeded user gets SEED_USER_PASSWORD (argon2-hashed).
All data is fake: example.com emails, documentation IP ranges only.
"""
import argparse
import random

import psycopg
from argon2 import PasswordHasher
from faker import Faker
from psycopg.types.json import Jsonb

from scripts._env import load_env_file, owner_conninfo, require

USERS = [
    ("admin1", "admin"),
    ("manager1", "manager"),
    ("manager2", "manager"),      # a manager cannot approve a request about themselves
    ("ir.lead1", "ir_lead"),
    ("ir.lead2", "ir_lead"),
    ("l1.analyst1", "l1_analyst"),
    ("l1.analyst2", "l1_analyst"),
    ("l1.analyst3", "l1_analyst"),
]
# One account per role for the VM demo. More are created through the admin page.
# The tests need the full USERS list (a second analyst and lead prove row-level security).
DEMO_USERS = [
    ("admin", "admin"),
    ("manager", "manager"),
    ("ir.lead", "ir_lead"),
    ("l1.analyst", "l1_analyst"),
]
STATUSES = ["new", "triaged", "escalated", "investigating", "resolved", "closed", "false_positive"]
SEVERITIES = ["low", "medium", "high", "critical"]
CATEGORIES = ["phishing", "malware", "unauthorised access", "data leak",
              "denial of service", "policy violation", "lost device"]
INCIDENT_COUNT = 60


def doc_ip(rng: random.Random) -> str:
    return f"{rng.choice(['192.0.2', '198.51.100'])}.{rng.randint(1, 254)}"


def seed_users(conn, fake: Faker, password_hash: str, users: list[tuple[str, str]]) -> dict[str, int]:
    for username, role in users:
        conn.execute(
            """INSERT INTO users (username, email, password_hash, display_name, role)
               VALUES (%s, %s, %s, %s, %s)
               ON CONFLICT (username) DO NOTHING""",
            (username, f"{username}@example.com", password_hash, fake.name(), role),
        )
    rows = conn.execute("SELECT username, id FROM users WHERE username = ANY(%s)",
                        ([u for u, _ in users],)).fetchall()
    return dict(rows)


def seed_incidents(conn, fake: Faker, rng: random.Random, ids: dict[str, int],
                   users: list[tuple[str, str]]) -> int:
    analysts = [ids[u] for u, r in users if r == "l1_analyst"]
    leads = [ids[u] for u, r in users if r == "ir_lead"]

    for n in range(INCIDENT_COUNT):
        status = STATUSES[n % len(STATUSES)]
        severity = SEVERITIES[(n // len(STATUSES)) % len(SEVERITIES)]
        reporter = rng.choice(analysts)                  # only L1 reports incidents
        analyst = rng.choice(analysts)                   # picked it up, not always the reporter
        cycle = n // len(STATUSES)
        returned = status == "triaged" and cycle % 3 == 1
        in_l1_pool = returned or status == "new" and cycle % 3 != 2
        category = rng.choice(CATEGORIES)
        ended = status in ("resolved", "closed", "false_positive")
        # L1 may end only Low and Medium cases. An IR lead checked the other false positives.
        escalated = (status in ("escalated", "investigating", "resolved", "closed")
                     or status == "false_positive" and severity in ("high", "critical"))
        owner = rng.choice(leads) if escalated and status != "escalated" else None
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
        deleted = n in (13, 41)

        incident_id, code = conn.execute(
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
            RETURNING id, incident_code""",
            {
                "title": f"{category.capitalize()} alert from {doc_ip(rng)}",
                "description": f"{fake.paragraph(nb_sentences=3)} Seen from {doc_ip(rng)} to {doc_ip(rng)}.",
                "severity": severity, "category": category, "personal": category == "data leak",
                "status": status, "reporter": reporter,
                "analyst": None if in_l1_pool else analyst, "owner": owner, "handoff": handoff,
                "outcome": outcome, "resolver": (owner or analyst) if ended else None,
                "age": age_hours, "escalated_after": escalated_after if escalated else None,
                "resolved_after": resolved_after if ended else None, "deleted": deleted,
            },
        ).fetchone()

        authors = [analyst, owner] if owner else [analyst]
        untouched = in_l1_pool and not returned          # nobody has worked on it yet
        for _ in range(0 if untouched else rng.randint(1, 3)):
            conn.execute(
                "INSERT INTO incident_notes (incident_id, author_id, body) VALUES (%s, %s, %s)",
                (incident_id, rng.choice(authors), fake.sentence(nb_words=12)),
            )
        if returned:
            conn.execute(
                "INSERT INTO incident_notes (incident_id, author_id, body) VALUES (%s, %s, %s)",
                (incident_id, analyst, "Returned to the L1 pool: end of my shift"),
            )
        # High and critical cases need evidence before they are escalated. Some others have it too.
        if escalated and (severity in ("high", "critical") or n % 3 == 0):
            log_lines = "\n".join(
                f"{doc_ip(rng)} -> {doc_ip(rng)} {rng.choice(['ALLOW', 'BLOCK'])} tcp/{rng.randint(1, 65535)}"
                for _ in range(rng.randint(5, 40)))
            conn.execute(
                """INSERT INTO evidence (incident_id, filename, description, content, added_by)
                   VALUES (%s, %s, %s, %s, %s)""",
                (incident_id, fake.file_name(extension="log"), "Synthetic firewall log extract",
                 log_lines.encode(), analyst),
            )
        if deleted:      # the app's deletes are recorded by the database, so these are too
            conn.execute(
                """INSERT INTO audit_log (actor_id, actor_role, action, target_type, target_id, outcome, detail)
                   VALUES (%s, 'ir_lead', 'incident.soft_delete', 'incident', %s, 'allowed', %s)""",
                (owner or leads[0], incident_id,
                 Jsonb({"incident_code": code, "reason": "Duplicate of another case (seed data)"})),
            )
    return INCIDENT_COUNT


def main() -> None:
    parser = argparse.ArgumentParser(description="Load synthetic users and incidents.")
    parser.add_argument("--demo", action="store_true",
                        help="seed exactly one account per role (admin, manager, ir.lead, l1.analyst)")
    users = DEMO_USERS if parser.parse_args().demo else USERS
    load_env_file()
    seed_password = require("SEED_USER_PASSWORD")
    fake = Faker("en_US")
    Faker.seed(6344)
    rng = random.Random(6344)

    with psycopg.connect(**owner_conninfo()) as conn:
        ids = seed_users(conn, fake, PasswordHasher().hash(seed_password), users)
        print(f"Users: {len(ids)} seeded accounts present")
        if conn.execute("SELECT count(*) FROM incidents").fetchone()[0]:
            print("Incidents already present, skipping incidents, notes and evidence")
        else:
            print(f"Incidents: created {seed_incidents(conn, fake, rng, ids, users)}")
    print("Done. Log in with a seeded username and SEED_USER_PASSWORD from your .env")


if __name__ == "__main__":
    main()
