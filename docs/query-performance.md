# Query performance (#246)

`python3 -B tests/query_plans.py` builds a private PostgreSQL server, loads
400,000 synthetic sessions for 100,000 users and checks the plan and the number
of buffers of each representative query. Buffer counts do not depend on the
speed of the machine, so they can fail a build. Times are for orientation.

| Query | Buffers | Time |
|---|---|---|
| Check one session | 10 | 0.09 ms |
| Lock a session for refresh | 5 to 6 | below 0.1 ms |
| Check eligibility | 7 | below 0.1 ms |
| Search users | 413 | 0.5 to 0.8 ms |
| Revoke all sessions of a user, before 0004 | 6,952 | 26.5 ms |
| Revoke all sessions of a user, with 0004 | 245 | 0.92 ms |

Bulk revocation was the only query that read a whole table. Migration 0004 adds
the partial index `auth_sessions_open_user` on realm and user for sessions that
are not revoked. It is 2.6 MiB for this data set and changes no constraint. The
cost is one more index entry for each new session.

Results come from PostgreSQL 16 on 2026-12-27. Repeat them on your data
before setting service targets. User search reads more pages as matches grow.
Its page size bounds the result, not the work.
