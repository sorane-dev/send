-- Oracle Cloud Infrastructure (OCI) NoSQL Database Cloud Service DDL for Sorane Send KVS.
-- Configure table capacity mode as ON_DEMAND for zero standing cost.
CREATE TABLE IF NOT EXISTS sdd_kv (
  pk STRING,
  sk STRING,
  rev LONG,
  val STRING,
  expires_at_ms LONG,
  PRIMARY KEY (SHARD(pk), sk)
) USING TTL 30 DAYS;
