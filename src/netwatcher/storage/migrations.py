"""Database schema migrations for netwatcher."""

# Current schema version - increment when adding new migrations
SCHEMA_VERSION = 3

# Migration scripts keyed by version number
# Each migration should be idempotent and include all DDL for that version
MIGRATIONS: dict[int, str] = {
    1: """
    -- Alerts table: stores all detected anomalies and IDS alerts
    CREATE TABLE IF NOT EXISTS alerts (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        alert_uuid TEXT UNIQUE NOT NULL,
        timestamp REAL NOT NULL,
        alert_type TEXT NOT NULL,  -- 'port_scan', 'bytes_spike', 'dns_anomaly', 'snort', 'suricata', 'custom'
        rule_id TEXT,              -- For IDS/custom rules
        severity INTEGER DEFAULT 2, -- 1=low, 2=medium, 3=high, 4=critical
        src_ip TEXT,
        dst_ip TEXT,
        src_port INTEGER,
        dst_port INTEGER,
        protocol TEXT,
        src_mac TEXT,
        title TEXT NOT NULL,
        description TEXT,
        raw_data TEXT,              -- JSON blob with full alert details
        acknowledged INTEGER DEFAULT 0,
        acknowledged_at REAL,
        acknowledged_by TEXT,
        suppressed INTEGER DEFAULT 0,
        notes TEXT
    );
    CREATE INDEX IF NOT EXISTS idx_alerts_timestamp ON alerts(timestamp);
    CREATE INDEX IF NOT EXISTS idx_alerts_type ON alerts(alert_type);
    CREATE INDEX IF NOT EXISTS idx_alerts_severity ON alerts(severity);
    CREATE INDEX IF NOT EXISTS idx_alerts_src_ip ON alerts(src_ip);
    CREATE INDEX IF NOT EXISTS idx_alerts_acknowledged ON alerts(acknowledged);

    -- Traffic summaries: aggregated traffic stats per time bucket
    CREATE TABLE IF NOT EXISTS traffic_summaries (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        timestamp REAL NOT NULL,    -- Bucket start time
        bucket_seconds INTEGER NOT NULL, -- Bucket size (60, 3600, 86400)
        src_ip TEXT NOT NULL,
        dst_ip TEXT,
        dst_port INTEGER,
        protocol TEXT,
        bytes_total INTEGER NOT NULL,
        packet_count INTEGER NOT NULL
    );
    CREATE INDEX IF NOT EXISTS idx_traffic_timestamp ON traffic_summaries(timestamp);
    CREATE INDEX IF NOT EXISTS idx_traffic_src_ip ON traffic_summaries(src_ip);
    CREATE INDEX IF NOT EXISTS idx_traffic_bucket ON traffic_summaries(bucket_seconds);

    -- Devices: network device inventory
    CREATE TABLE IF NOT EXISTS devices (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        mac TEXT UNIQUE NOT NULL,
        first_seen REAL NOT NULL,
        last_seen REAL NOT NULL,
        vendor TEXT,
        hostname TEXT,
        user_label TEXT,
        is_known INTEGER DEFAULT 0,
        notes TEXT
    );
    CREATE INDEX IF NOT EXISTS idx_devices_mac ON devices(mac);
    CREATE INDEX IF NOT EXISTS idx_devices_last_seen ON devices(last_seen);

    -- Device IPs: track IP assignments over time
    CREATE TABLE IF NOT EXISTS device_ips (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        device_id INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
        ip TEXT NOT NULL,
        first_seen REAL NOT NULL,
        last_seen REAL NOT NULL,
        UNIQUE(device_id, ip)
    );
    CREATE INDEX IF NOT EXISTS idx_device_ips_device ON device_ips(device_id);
    CREATE INDEX IF NOT EXISTS idx_device_ips_ip ON device_ips(ip);

    -- Device baselines: learned normal behavior per device
    CREATE TABLE IF NOT EXISTS device_baselines (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        device_id INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
        metric_type TEXT NOT NULL,  -- 'bytes_per_hour', 'connections_per_hour', 'unique_ports'
        hour_of_day INTEGER,        -- 0-23 for time-of-day patterns (NULL for overall)
        day_of_week INTEGER,        -- 0-6 for day-of-week patterns (NULL for overall)
        mean_value REAL NOT NULL,
        stddev_value REAL NOT NULL,
        sample_count INTEGER NOT NULL,
        last_updated REAL NOT NULL,
        UNIQUE(device_id, metric_type, hour_of_day, day_of_week)
    );
    CREATE INDEX IF NOT EXISTS idx_baselines_device ON device_baselines(device_id);

    -- Connections: flow records for investigation
    CREATE TABLE IF NOT EXISTS connections (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        start_time REAL NOT NULL,
        end_time REAL,
        src_ip TEXT NOT NULL,
        dst_ip TEXT NOT NULL,
        src_port INTEGER,
        dst_port INTEGER,
        protocol TEXT NOT NULL,
        bytes_sent INTEGER DEFAULT 0,
        bytes_recv INTEGER DEFAULT 0,
        packet_count INTEGER DEFAULT 0
    );
    CREATE INDEX IF NOT EXISTS idx_connections_start ON connections(start_time);
    CREATE INDEX IF NOT EXISTS idx_connections_src ON connections(src_ip);
    CREATE INDEX IF NOT EXISTS idx_connections_dst ON connections(dst_ip);

    -- DNS queries: DNS query log for analysis
    CREATE TABLE IF NOT EXISTS dns_queries (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        timestamp REAL NOT NULL,
        src_ip TEXT NOT NULL,
        query_name TEXT NOT NULL,
        query_type TEXT,
        response_ip TEXT,
        is_anomalous INTEGER DEFAULT 0,
        anomaly_reason TEXT
    );
    CREATE INDEX IF NOT EXISTS idx_dns_timestamp ON dns_queries(timestamp);
    CREATE INDEX IF NOT EXISTS idx_dns_src ON dns_queries(src_ip);
    CREATE INDEX IF NOT EXISTS idx_dns_query ON dns_queries(query_name);

    -- Custom rules: user-defined detection rules
    CREATE TABLE IF NOT EXISTS rules (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        rule_uuid TEXT UNIQUE NOT NULL,
        name TEXT NOT NULL,
        description TEXT,
        rule_type TEXT NOT NULL,    -- 'detection', 'whitelist', 'suppression'
        enabled INTEGER DEFAULT 1,
        severity INTEGER DEFAULT 2,
        definition TEXT NOT NULL,   -- JSON rule definition
        created_at REAL NOT NULL,
        updated_at REAL NOT NULL
    );
    CREATE INDEX IF NOT EXISTS idx_rules_type ON rules(rule_type);
    CREATE INDEX IF NOT EXISTS idx_rules_enabled ON rules(enabled);
    """,
    2: """
    -- AI-generated security reports
    CREATE TABLE IF NOT EXISTS reports (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        report_uuid TEXT UNIQUE NOT NULL,
        period_start REAL,
        period_end REAL,
        generated_at REAL,
        model TEXT,
        summary_markdown TEXT,
        digest_json TEXT
    );
    CREATE INDEX IF NOT EXISTS idx_reports_generated_at ON reports(generated_at);
    """,
    3: """
    -- Application settings: small key/value store for persisted runtime state
    -- (e.g. the home-network gateway MAC for the away-from-home guard). The DB
    -- is used rather than a dotfile because ~/.netwatcher is root-owned.
    CREATE TABLE IF NOT EXISTS app_settings (
        key TEXT PRIMARY KEY,
        value TEXT NOT NULL
    );
    """,
}
