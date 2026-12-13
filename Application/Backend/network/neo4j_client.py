import logging
from neo4j import GraphDatabase
from django.conf import settings

logger = logging.getLogger(__name__)

class Neo4jClient:
    _instance = None

    def __new__(cls):
        if cls._instance is None:
            cls._instance = super(Neo4jClient, cls).__new__(cls)
            cls._instance.driver = None
            try:
                cls._instance.driver = GraphDatabase.driver(
                    settings.NEO4J_URI,
                    auth=(settings.NEO4J_USER, settings.NEO4J_PASSWORD),
                    connection_timeout=5,
                    max_connection_lifetime=300,
                    notifications_min_severity="OFF",  # suppress "type doesn't exist yet" noise
                )
                cls._instance.driver.verify_connectivity()
            except Exception as e:
                logger.error(f"Failed to connect to Neo4j: {e}")
                # Reset to None so get_session() returns None immediately
                if cls._instance.driver:
                    try:
                        cls._instance.driver.close()
                    except Exception:
                        pass
                cls._instance.driver = None
        return cls._instance

    def get_session(self):
        if self.driver:
            return self.driver.session()
        return None

    def close(self):
        if self.driver:
            self.driver.close()

neo4j_client = Neo4jClient()
