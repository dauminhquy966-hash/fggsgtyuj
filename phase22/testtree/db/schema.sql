CREATE TABLE users (id INT PRIMARY KEY, account VARCHAR(64), role VARCHAR(16));
CREATE TABLE settings (`key` VARCHAR(100), value TEXT);
-- tests SQL coverage + SQLite-branch tagging while engine verdict is MYSQL
ATTACH DATABASE '/tmp/legacy-audit-test.db' AS legacy;
