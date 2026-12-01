# PostgreSQL CI client

The customer-hosted database integration job runs the complete ordered migration
and tenant-isolation regression sequence against PostgreSQL 16 and PostgreSQL 17.
Both versions are CI compatibility targets; this matrix does not, by itself,
declare either version a supported production deployment target.

Each official PostgreSQL service image includes `psql`, so the runner does not
need to install a second client package from an external Ubuntu mirror. The
workflow creates a small runner-side wrapper that invokes `psql` through
`docker exec`. It forwards the test password, `PGAPPNAME`, and bounded
concurrency-test release-marker paths.

SQL files are checked out on the runner and passed to `psql` through standard
input with `ON_ERROR_STOP=1`. The full migration chain is applied in numeric
order on a fresh disposable database for each matrix version. SQL regression
fixtures exercise tenant isolation, role boundaries, replay protection,
atomic admission, audit immutability, consent revocation and transaction
rollback/session-context reset.

This CI job is not a production migration/rollback rehearsal. Enterprise
migrations remain forward-only unless a migration-specific recovery procedure
is documented and reviewed. Before a customer upgrade, take and verify a
restorable database backup or snapshot, rehearse the forward migration on a
representative clone, and define a restore-based recovery point. Do not attempt
ad hoc reverse SQL against live customer data.
