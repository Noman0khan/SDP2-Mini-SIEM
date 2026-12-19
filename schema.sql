-- Mini SIEM database schema (MySQL 8 / MariaDB)
-- The application creates this automatically on first run,
-- but you can also run this file manually in MySQL Workbench.

CREATE DATABASE IF NOT EXISTS mini_siem CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
USE mini_siem;

-- One row per parsed SSH log line
CREATE TABLE IF NOT EXISTS logs (
    id           INT AUTO_INCREMENT PRIMARY KEY,
    log_time     DATETIME     NOT NULL,
    hostname     VARCHAR(100),
    username     VARCHAR(100),
    ip_address   VARCHAR(45),
    event_type   VARCHAR(30)  NOT NULL,          -- FAILED_PASSWORD, ACCEPTED_PASSWORD, ...
    status       VARCHAR(10)  NOT NULL,          -- SUCCESS / FAILED
    severity     VARCHAR(10)  NOT NULL,          -- INFO / LOW / MEDIUM
    raw_log      TEXT         NOT NULL,
    raw_hash     CHAR(64)     NOT NULL,          -- SHA-256 of the raw line (prevents duplicate import)
    source_file  VARCHAR(255),
    imported_at  DATETIME     DEFAULT CURRENT_TIMESTAMP,
    is_archived  TINYINT(1)   NOT NULL DEFAULT 0,
    UNIQUE KEY uq_logs_hash (raw_hash),
    INDEX idx_logs_time (log_time),
    INDEX idx_logs_ip (ip_address),
    INDEX idx_logs_user (username),
    INDEX idx_logs_status (status)
);

-- One row per security alert produced by the detection engine
CREATE TABLE IF NOT EXISTS alerts (
    id             INT AUTO_INCREMENT PRIMARY KEY,
    rule_id        VARCHAR(5)   NOT NULL,        -- R1 / R2 / R3
    rule_name      VARCHAR(60)  NOT NULL,
    reason         VARCHAR(255) NOT NULL,
    ip_address     VARCHAR(45)  NOT NULL,
    alert_time     DATETIME     NOT NULL,        -- time of the event that triggered the alert
    attempt_count  INT          NOT NULL,
    severity       VARCHAR(10)  NOT NULL,        -- HIGH / MEDIUM
    status         VARCHAR(15)  NOT NULL DEFAULT 'NEW',   -- NEW / ACKNOWLEDGED / RESOLVED
    created_at     DATETIME     DEFAULT CURRENT_TIMESTAMP,
    is_archived    TINYINT(1)   NOT NULL DEFAULT 0,
    UNIQUE KEY uq_alert (rule_id, ip_address, alert_time),
    INDEX idx_alerts_sev (severity)
);

-- One row per imported log FILE (the SHA-256 of the whole file stops the same
-- file from being imported twice, even if the log year is changed)
CREATE TABLE IF NOT EXISTS import_history (
    id           INT AUTO_INCREMENT PRIMARY KEY,
    file_name    VARCHAR(255) NOT NULL,
    file_hash    CHAR(64)     NOT NULL,          -- SHA-256 of the file content
    imported_at  DATETIME     DEFAULT CURRENT_TIMESTAMP,
    total_lines  INT          NOT NULL DEFAULT 0,
    parsed_lines INT          NOT NULL DEFAULT 0,
    UNIQUE KEY uq_import_file_hash (file_hash)
);
