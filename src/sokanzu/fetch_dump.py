"""Init container of the Neo4j reader: copy the newest dumps/*.dump to $DUMP_DIR/neo4j.dump.

Keys are dumps/<UTC time>.dump (sync.py), so the newest sorts last. No dump yet (before the first sync) fails the
init container, so the reader stays not Ready: read-only Neo4j cannot create an empty database. The pod retries, and
the first sync recreates it (sync.py restart_reader).
"""

import os
import pathlib

import boto3


def main() -> int:
    """`python -m sokanzu fetch-dump`."""
    bucket = os.environ["DUMP_BUCKET"]
    target = pathlib.Path(os.environ.get("DUMP_DIR", "/dump")) / "neo4j.dump"
    s3 = boto3.client("s3", region_name=os.environ.get("AWS_REGION", "us-east-1"))
    keys = [
        item["Key"]
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket, Prefix="dumps/")
        for item in page.get("Contents", [])
        if item["Key"].endswith(".dump")
    ]
    if not keys:
        raise SystemExit(f"fetch-dump: no dump in s3://{bucket}/dumps/ yet; run the sync first")
    newest = max(keys)
    s3.download_file(bucket, newest, str(target))
    print(f"fetch-dump: s3://{bucket}/{newest} -> {target} ({target.stat().st_size} bytes)")
    return 0
