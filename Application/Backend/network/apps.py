from django.apps import AppConfig
import sys


class NetworkConfig(AppConfig):
    name = "network"

    def ready(self):
        # Only run once — StatReloader calls ready() in the child process
        import os
        if os.environ.get("RUN_MAIN") == "true":
            self._check_connections()

    def _check_connections(self):
        GREEN = "\033[92m"
        RED   = "\033[91m"
        CYAN  = "\033[96m"
        BOLD  = "\033[1m"
        RESET = "\033[0m"

        print(f"\n{BOLD}{CYAN}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━")
        print(f"  Backend Startup — Database Connectivity")
        print(f"━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━{RESET}")

        # ── PostgreSQL ──────────────────────────────────────────────────────
        try:
            from django.db import connection
            connection.ensure_connection()
            db = connection.settings_dict
            print(f"  {GREEN}✔  PostgreSQL{RESET}  →  {db['HOST']}:{db['PORT']}  /  db: {db['NAME']}")
        except Exception as e:
            print(f"  {RED}✘  PostgreSQL{RESET}  →  FAILED — {e}")

        # ── Neo4j ───────────────────────────────────────────────────────────
        try:
            from django.conf import settings
            from neo4j import GraphDatabase
            driver = GraphDatabase.driver(
                settings.NEO4J_URI,
                auth=(settings.NEO4J_USER, settings.NEO4J_PASSWORD)
            )
            driver.verify_connectivity()
            driver.close()
            print(f"  {GREEN}✔  Neo4j     {RESET}  →  {settings.NEO4J_URI}  /  user: {settings.NEO4J_USER}")
        except Exception as e:
            print(f"  {RED}✘  Neo4j     {RESET}  →  FAILED — {e}")

        print(f"{BOLD}{CYAN}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━{RESET}\n")
