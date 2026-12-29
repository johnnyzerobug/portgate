-- PortGate Initial Schema Migration (v1)
-- Strictly aligned with docs/detailed-design.md §2.1 (Tables 1–10: 11 business tables).

-- 1. admin_users
CREATE TABLE admin_users (
    id              TEXT    PRIMARY KEY,
    username        TEXT    NOT NULL UNIQUE,
    password_hash   TEXT    NOT NULL,
    failed_attempts INTEGER NOT NULL DEFAULT 0 CHECK (failed_attempts >= 0),
    locked_until_ms INTEGER,
    last_login_at_ms INTEGER,
    created_at_ms   INTEGER NOT NULL,
    updated_at_ms   INTEGER NOT NULL
);

-- 2. admin_sessions
CREATE TABLE admin_sessions (
    id            TEXT    PRIMARY KEY,
    admin_id      TEXT    NOT NULL REFERENCES admin_users(id) ON DELETE CASCADE,
    token_hash    TEXT    NOT NULL UNIQUE,
    remote_ip     TEXT    NOT NULL,
    user_agent    TEXT    NOT NULL,
    expires_at_ms INTEGER NOT NULL,
    revoked_at_ms INTEGER,
    created_at_ms INTEGER NOT NULL
);

CREATE INDEX idx_admin_sessions_admin_id ON admin_sessions(admin_id);
CREATE INDEX idx_admin_sessions_expires_at ON admin_sessions(expires_at_ms);

-- 3. identities
CREATE TABLE identities (
    id                       TEXT    PRIMARY KEY,
    name                     TEXT    NOT NULL UNIQUE,
    group_tag                TEXT    NOT NULL DEFAULT '',
    remark                   TEXT    NOT NULL DEFAULT '',
    secret_hash              TEXT    NOT NULL,
    secret_version           INTEGER NOT NULL DEFAULT 1 CHECK (secret_version >= 1),
    approval_mode            TEXT    NOT NULL CHECK (approval_mode IN ('auto', 'manual')),
    max_concurrent_sessions  INTEGER NOT NULL DEFAULT 3 CHECK (max_concurrent_sessions >= 1),
    max_mappings_per_session INTEGER NOT NULL DEFAULT 10 CHECK (max_mappings_per_session >= 1),
    allowed_protocols        TEXT    NOT NULL CHECK (allowed_protocols IN ('tcp', 'udp', 'both')),
    max_single_duration_sec  INTEGER NOT NULL DEFAULT 28800 CHECK (max_single_duration_sec >= 1),
    max_total_duration_sec   INTEGER NOT NULL DEFAULT 86400 CHECK (max_total_duration_sec >= 1),
    bandwidth_limit_kbps     INTEGER NOT NULL DEFAULT 0 CHECK (bandwidth_limit_kbps >= 0),
    total_expires_at_ms      INTEGER,
    status                   TEXT    NOT NULL DEFAULT 'enabled' CHECK (status IN ('enabled', 'disabled')),
    created_at_ms            INTEGER NOT NULL,
    updated_at_ms            INTEGER NOT NULL
);

CREATE INDEX idx_identities_group_tag ON identities(group_tag);
CREATE INDEX idx_identities_status ON identities(status);

-- 4. sessions
CREATE TABLE sessions (
    id                   TEXT    PRIMARY KEY,
    identity_id          TEXT    NOT NULL REFERENCES identities(id) ON DELETE CASCADE,
    instance_id          TEXT    NOT NULL,
    secret_version       INTEGER NOT NULL CHECK (secret_version >= 1),
    session_remark       TEXT    NOT NULL DEFAULT '',
    hostname             TEXT    NOT NULL DEFAULT '',
    platform             TEXT    NOT NULL CHECK (platform IN ('linux', 'macos', 'windows')),
    arch                 TEXT    NOT NULL CHECK (arch IN ('amd64', 'arm64')),
    client_version       TEXT    NOT NULL,
    remote_ip            TEXT    NOT NULL,
    geo_source           TEXT    NOT NULL DEFAULT 'unknown' CHECK (geo_source IN ('geoip', 'lan', 'unknown')),
    geo_country_code     TEXT    NOT NULL DEFAULT '',
    geo_country          TEXT    NOT NULL DEFAULT '',
    geo_city             TEXT    NOT NULL DEFAULT '',
    geo_lat              REAL,
    geo_lng              REAL,
    status               TEXT    NOT NULL CHECK (status IN (
                             'pending_approval',
                             'active',
                             'pending_renewal',
                             'reconnecting',
                             'expired',
                             'rejected',
                             'force_closed',
                             'closed'
                         )),
    expires_at_ms        INTEGER,
    renew_count          INTEGER NOT NULL DEFAULT 0 CHECK (renew_count >= 0),
    total_granted_sec    INTEGER NOT NULL DEFAULT 0 CHECK (total_granted_sec >= 0),
    last_heartbeat_at_ms INTEGER NOT NULL,
    rtt_ms               INTEGER NOT NULL DEFAULT 0 CHECK (rtt_ms >= 0),
    grace_until_ms       INTEGER,
    terminate_reason     TEXT    NOT NULL DEFAULT '',
    created_at_ms        INTEGER NOT NULL,
    closed_at_ms         INTEGER
);

CREATE INDEX idx_sessions_identity_id ON sessions(identity_id);
CREATE INDEX idx_sessions_status ON sessions(status);
CREATE INDEX idx_sessions_expires_at ON sessions(expires_at_ms);

-- Enforce one active/non-terminal session per (identity_id, instance_id) while allowing
-- multiple distinct devices (different instance_id) to run concurrently under the same identity.
CREATE UNIQUE INDEX idx_sessions_active_instance
    ON sessions(identity_id, instance_id)
    WHERE status IN ('pending_approval', 'active', 'pending_renewal', 'reconnecting');

-- 5. socket_mappings
CREATE TABLE socket_mappings (
    id                TEXT    PRIMARY KEY,
    session_id        TEXT    NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
    local_rule_id     TEXT    NOT NULL,
    mapping_slot      INTEGER NOT NULL CHECK (mapping_slot >= 0 AND mapping_slot <= 65535),
    protocol          TEXT    NOT NULL CHECK (protocol IN ('tcp', 'udp')),
    target_ip         TEXT    NOT NULL,
    target_port       INTEGER NOT NULL CHECK (target_port >= 1 AND target_port <= 65535),
    remark            TEXT    NOT NULL DEFAULT '',
    public_port       INTEGER CHECK (public_port IS NULL OR (public_port >= 1 AND public_port <= 65535)),
    status            TEXT    NOT NULL CHECK (status IN (
                          'pending_approval',
                          'listening',
                          'paused_by_admin',
                          'rejected',
                          'released'
                      )),
    target_health     TEXT    NOT NULL DEFAULT 'unknown' CHECK (target_health IN ('unknown', 'ok', 'unreachable')),
    target_health_msg TEXT    NOT NULL DEFAULT '',
    active_conns      INTEGER NOT NULL DEFAULT 0 CHECK (active_conns >= 0),
    bytes_in          INTEGER NOT NULL DEFAULT 0 CHECK (bytes_in >= 0),
    bytes_out         INTEGER NOT NULL DEFAULT 0 CHECK (bytes_out >= 0),
    created_at_ms     INTEGER NOT NULL,
    updated_at_ms     INTEGER NOT NULL
);

CREATE INDEX idx_socket_mappings_session_id ON socket_mappings(session_id);
CREATE INDEX idx_socket_mappings_status ON socket_mappings(status);

CREATE UNIQUE INDEX idx_socket_mappings_active_rule
    ON socket_mappings(session_id, local_rule_id)
    WHERE status NOT IN ('released', 'rejected');

CREATE UNIQUE INDEX idx_socket_mappings_session_slot
    ON socket_mappings(session_id, mapping_slot);

-- 6. approval_requests
CREATE TABLE approval_requests (
    id                     TEXT    PRIMARY KEY,
    identity_id            TEXT    NOT NULL REFERENCES identities(id) ON DELETE CASCADE,
    session_id             TEXT    NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
    request_type           TEXT    NOT NULL CHECK (request_type IN ('new_session', 'mapping_delta', 'session_renew')),
    payload_json           TEXT    NOT NULL,
    requested_duration_sec INTEGER CHECK (requested_duration_sec IS NULL OR requested_duration_sec >= 1),
    granted_duration_sec   INTEGER CHECK (granted_duration_sec IS NULL OR granted_duration_sec >= 1),
    status                 TEXT    NOT NULL CHECK (status IN ('pending', 'approved', 'rejected', 'cancelled')),
    decision_note          TEXT    NOT NULL DEFAULT '',
    created_at_ms          INTEGER NOT NULL,
    decided_at_ms          INTEGER
);

CREATE INDEX idx_approval_requests_identity_id ON approval_requests(identity_id);
CREATE INDEX idx_approval_requests_session_id ON approval_requests(session_id);
CREATE INDEX idx_approval_requests_status ON approval_requests(status);

-- 7. port_leases
CREATE TABLE port_leases (
    port              INTEGER NOT NULL CHECK (port >= 1 AND port <= 65535),
    protocol          TEXT    NOT NULL CHECK (protocol IN ('tcp', 'udp')),
    status            TEXT    NOT NULL CHECK (status IN ('allocated', 'cooling')),
    mapping_id        TEXT    REFERENCES socket_mappings(id) ON DELETE SET NULL,
    session_id        TEXT    REFERENCES sessions(id) ON DELETE SET NULL,
    identity_id       TEXT    NOT NULL REFERENCES identities(id) ON DELETE CASCADE,
    allocated_at_ms   INTEGER NOT NULL,
    released_at_ms    INTEGER,
    cooldown_until_ms INTEGER,
    PRIMARY KEY (port, protocol)
);

CREATE UNIQUE INDEX idx_port_leases_mapping_id
    ON port_leases(mapping_id)
    WHERE mapping_id IS NOT NULL;

CREATE INDEX idx_port_leases_status ON port_leases(status);
CREATE INDEX idx_port_leases_session_id ON port_leases(session_id);
CREATE INDEX idx_port_leases_cooldown_until ON port_leases(cooldown_until_ms);

-- 8. access_rules
CREATE TABLE access_rules (
    id            TEXT    PRIMARY KEY,
    scope_type    TEXT    NOT NULL CHECK (scope_type IN ('global', 'session', 'mapping')),
    scope_id      TEXT    NOT NULL DEFAULT '',
    cidr          TEXT    NOT NULL,
    enabled       INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1)),
    remark        TEXT    NOT NULL DEFAULT '',
    created_at_ms INTEGER NOT NULL,
    CHECK (
        (scope_type = 'global' AND scope_id = '')
        OR (scope_type IN ('session', 'mapping') AND scope_id <> '')
    )
);

CREATE INDEX idx_access_rules_scope ON access_rules(scope_type, scope_id);
CREATE UNIQUE INDEX idx_access_rules_unique_cidr ON access_rules(scope_type, scope_id, cidr);

-- 9. audit_logs (append-only; intentionally no FK cascade so audit history outlives deleted entities)
CREATE TABLE audit_logs (
    id            TEXT    PRIMARY KEY,
    event_type    TEXT    NOT NULL,
    actor_type    TEXT    NOT NULL CHECK (actor_type IN ('admin', 'identity', 'system')),
    actor_name    TEXT    NOT NULL,
    identity_id   TEXT,
    session_id    TEXT,
    mapping_id    TEXT,
    remote_ip     TEXT    NOT NULL DEFAULT '',
    detail_json   TEXT    NOT NULL DEFAULT '{}',
    created_at_ms INTEGER NOT NULL
);

CREATE INDEX idx_audit_logs_event_type ON audit_logs(event_type);
CREATE INDEX idx_audit_logs_identity_id ON audit_logs(identity_id);
CREATE INDEX idx_audit_logs_session_id ON audit_logs(session_id);
CREATE INDEX idx_audit_logs_mapping_id ON audit_logs(mapping_id);
CREATE INDEX idx_audit_logs_created_at ON audit_logs(created_at_ms);

-- 10a. system_settings
CREATE TABLE system_settings (
    key           TEXT    PRIMARY KEY,
    value_json    TEXT    NOT NULL,
    updated_at_ms INTEGER NOT NULL
);

-- 10b. client_artifacts
CREATE TABLE client_artifacts (
    id             TEXT    PRIMARY KEY,
    platform       TEXT    NOT NULL CHECK (platform IN ('linux', 'macos', 'windows')),
    arch           TEXT    NOT NULL CHECK (arch IN ('amd64', 'arm64', 'universal')),
    version        TEXT    NOT NULL,
    file_path      TEXT    NOT NULL,
    file_size      INTEGER NOT NULL CHECK (file_size >= 0),
    sha256         TEXT    NOT NULL,
    is_active      INTEGER NOT NULL DEFAULT 0 CHECK (is_active IN (0, 1)),
    uploaded_at_ms INTEGER NOT NULL,
    CHECK (arch <> 'universal' OR platform = 'macos')
);

CREATE INDEX idx_client_artifacts_platform_arch ON client_artifacts(platform, arch);

CREATE UNIQUE INDEX idx_client_artifacts_active_target
    ON client_artifacts(platform, arch)
    WHERE is_active = 1;
