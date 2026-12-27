"""Compare plans for representative queries with and without migration 0004 (#246).

Seeds a disposable cluster with synthetic rows, then reports the scan types,
buffers and execution time of each query. Constraints are left untouched.
"""
import json
from statistics import median
import sys

from .rehearsal import Cluster

REALMS, USERS, SESSIONS = 20, 100_000, 400_000
REPEATS = 7
INDEX = "auth_sessions_open_user"

SEED = f"""
INSERT INTO realms(id,slug) SELECT md5('r'||i)::uuid,'r'||i FROM generate_series(0,{REALMS - 1}) i;
INSERT INTO users(realm_id,id,login)
  SELECT md5('r'||i%{REALMS})::uuid,md5('u'||i)::uuid,'user'||i FROM generate_series(0,{USERS - 1}) i;
INSERT INTO public_clients(realm_id,client_id) SELECT id,'web' FROM realms;
INSERT INTO client_redirects SELECT id,'web','https://app.example.test/cb' FROM realms;
-- One session in ten is open. The rest are the history that retention keeps.
INSERT INTO auth_sessions(realm_id,session_id,user_id,client_id,issued_at,last_activity,idle_seconds,expires_at,revoked)
  SELECT md5('r'||(i%{USERS})%{REALMS})::uuid,md5('s'||i)::uuid,md5('u'||i%{USERS})::uuid,'web',
         now(),now(),86400,now()+interval '2 days',i%10<>(i/{USERS})%10
  FROM generate_series(0,{SESSIONS - 1}) i;
VACUUM (ANALYZE) realms,users,public_clients,client_redirects,auth_sessions;
"""

# User 20 belongs to realm 0. Session 20 is its only open session.
R, U, S = "md5('r0')::uuid", "md5('u20')::uuid", "md5('s20')::uuid"
QUERIES = {
    "authorize": f"SELECT version FROM active_sessions WHERE realm_id={R} AND session_id={S} "
                 f"AND user_id={U} AND client_id='web'",
    "eligible": f"SELECT 1 FROM active_identities WHERE realm_id={R} AND user_id={U} "
                "AND client_id='web' AND redirect_uri='https://app.example.test/cb'",
    "lock_session": f"SELECT * FROM auth_sessions WHERE realm_id={R} AND session_id={S} "
                    f"AND user_id={U} AND client_id='web' FOR UPDATE",
    "revoke_user": f"UPDATE auth_sessions SET revoked=true,version=version+1 "
                   f"WHERE realm_id={R} AND user_id={U} AND NOT revoked",
    "search_users": "SELECT u.id,u.login FROM users u JOIN realms r ON r.id=u.realm_id "
                    f"WHERE u.realm_id={R} AND r.state='active' AND u.state='active' "
                    "AND u.id>'00000000-0000-0000-0000-000000000000' AND starts_with(u.login,'user2') "
                    "ORDER BY u.id LIMIT 51",
}
CONSTRAINTS = "SELECT string_agg(conrelid::regclass||pg_get_constraintdef(oid),'|' ORDER BY oid) FROM pg_constraint " \
              "WHERE connamespace='public'::regnamespace"


def scans(node):
    found = [f"{node['Node Type']}:{node.get('Relation Name') or node.get('Index Name')}"] \
        if "Scan" in node["Node Type"] else []
    for child in node.get("Plans", ()):
        found += scans(child)
    return sorted(set(found))


def explain(cluster, query):
    times = []
    for _ in range(REPEATS):
        # Roll back so that every repeat sees the same rows.
        text = cluster.sql(f"BEGIN; EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) {query}; ROLLBACK")
        result = json.loads(text)[0]
        times.append(result["Execution Time"])
    plan = result["Plan"]
    return {"scans": scans(plan), "buffers": plan["Shared Hit Blocks"] + plan["Shared Read Blocks"],
            "execution_ms": round(median(times), 3)}


def report():
    with Cluster(replicas=0) as cluster:
        # Bulk loading does not need to wait for the standby.
        for statement in SEED.split(";\n"):
            if statement.strip():
                cluster.sql(f"SET synchronous_commit=local; {statement}" if "VACUUM" not in statement else statement)
        constraints = cluster.sql(CONSTRAINTS)
        definition = cluster.sql(f"SELECT pg_get_indexdef('{INDEX}'::regclass)")
        after = {name: explain(cluster, q) for name, q in QUERIES.items()}
        size = int(cluster.sql(f"SELECT pg_relation_size('{INDEX}')"))
        cluster.sql(f"DROP INDEX {INDEX}")
        before = {name: explain(cluster, q) for name, q in QUERIES.items()}
        cluster.sql(definition)
        if cluster.sql(CONSTRAINTS) != constraints:
            raise RuntimeError("constraints changed")
        return {"rows": {"realms": REALMS, "users": USERS, "sessions": SESSIONS},
                "server": cluster.sql("SHOW server_version"), "index_bytes": size,
                "queries": {name: {"before": before[name], "after": after[name]} for name in QUERIES}}


if __name__ == "__main__":
    print(json.dumps(report(), indent=1, sort_keys=True))
    sys.exit(0)
