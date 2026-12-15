"""Load synthetic users and incidents. Safe to run twice.

    python -m scripts.seed

Connects as the owner account. Every seeded user gets SEED_USER_PASSWORD (argon2-hashed).
All data is fake: example.com emails, documentation IP ranges only.
"""
import hashlib
import random

import psycopg
from argon2 import PasswordHasher
from faker import Faker

from scripts._env import load_env_file, owner_conninfo, require

USERS = [
    ("admin1", "admin"),
    ("manager1", "manager"),
    ("ir.lead1", "ir_lead"),
    ("ir.lead2", "ir_lead"),
    ("l1.analyst1", "l1_analyst"),
    ("l1.analyst2", "l1_analyst"),
    ("l1.analyst3", "l1_analyst"),
]
STATUSES = ["new", "triaged", "escalated", "investigating", "resolved", "closed", "false_positive"]
SEVERITIES = ["low", "medium", "high", "critical"]
CATEGORIES = ["phishing", "malware", "unauthorised access", "data leak",
              "denial of service", "policy violation", "lost device"]
INCIDENT_COUNT = 60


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
    analysts = [ids[u] for u, r in USERS if r == "l1_analyst"]
    leads = [ids[u] for u, r in USERS if r == "ir_lead"]

    for n in range(INCIDENT_COUNT):
        status = STATUSES[n % len(STATUSES)]
        severity = SEVERITIES[(n // len(STATUSES)) % len(SEVERITIES)]
        reporter = rng.choice(analysts) if n % 5 else rng.choice(leads)
        if status == "false_positive" and reporter in analysts:
            severity = rng.choice(["low", "medium"])     # the L1 limit
        category = rng.choice(CATEGORIES)
        passed_escalation = status in ("escalated", "investigating", "resolved", "closed")
        owner = rng.choice(leads) if status in ("investigating", "resolved", "closed") else None
        handoff = (f"Handoff: {category} on host ws-{rng.randint(100, 999)}, "
                   f"source {doc_ip(rng)}. {fake.sentence()}") if passed_escalation else None
        soft_deleted = n in (13, 41)

        incident_id = conn.execute(
            """INSERT INTO incidents (title, description, severity, category, status,
                                      reporter_id, owner_id, handoff_note, created_at, deleted_at)
               VALUES (%s, %s, %s, %s, %s, %s, %s, %s,
                       now() - make_interval(days => %s), CASE WHEN %s THEN now() END)
               RETURNING id""",
            (f"{category.capitalize()} alert from {doc_ip(rng)}",
             f"{fake.paragraph(nb_sentences=3)} Seen from {doc_ip(rng)} to {doc_ip(rng)}.",
             severity, category, status, reporter, owner, handoff,
             rng.randint(0, 60), soft_deleted),
        ).fetchone()[0]

        for _ in range(rng.randint(1, 3)):
            conn.execute(
                "INSERT INTO incident_notes (incident_id, author_id, body) VALUES (%s, %s, %s)",
                (incident_id, rng.choice([reporter] + leads), fake.sentence(nb_words=12)),
            )
        if passed_escalation and n % 3 == 0:
            blob = fake.binary(length=rng.randint(200, 4000))
            conn.execute(
                """INSERT INTO evidence (incident_id, filename, sha256, size_bytes, added_by)
                   VALUES (%s, %s, %s, %s, %s)""",
                (incident_id, f"{fake.file_name(extension='pcap')}",
                 hashlib.sha256(blob).hexdigest(), len(blob), rng.choice(leads)),
            )
    return INCIDENT_COUNT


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
