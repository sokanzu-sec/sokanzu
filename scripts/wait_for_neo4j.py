"""Wait until a Neo4j accepts Bolt (NEO4J_WAIT_URI, user neo4j, NEO4J_WAIT_PASSWORD); fail after 180 s."""

import os
import time

import neo4j

auth = ("neo4j", os.environ["NEO4J_WAIT_PASSWORD"])
deadline = time.monotonic() + 180
while True:
    try:
        with neo4j.GraphDatabase.driver(os.environ["NEO4J_WAIT_URI"], auth=auth, connection_timeout=5) as driver:
            driver.verify_connectivity()
        break
    except (neo4j.exceptions.ServiceUnavailable, neo4j.exceptions.AuthError, ValueError, OSError) as error:
        if time.monotonic() > deadline:
            raise SystemExit(f"Neo4j never accepted Bolt: {error}") from error
        time.sleep(2)
