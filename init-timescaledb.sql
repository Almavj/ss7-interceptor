-- TimescaleDB initialization script for SS7 Interceptor
-- Run as postgres superuser

-- Enable required extensions
CREATE EXTENSION IF NOT EXISTS timescaledb CASCADE;
CREATE EXTENSION IF NOT EXISTS pgcrypto;
CREATE EXTENSION IF NOT EXISTS "uuid-ossp";

-- Create application user
DO $$
BEGIN
    IF NOT EXISTS (SELECT FROM pg_catalog.pg_roles WHERE rolname = 'ss7') THEN
        CREATE ROLE ss7 WITH LOGIN PASSWORD 'changeme';
    END IF;
END
$$;

-- Create database
SELECT 'CREATE DATABASE ss7_interceptor OWNER ss7'
WHERE NOT EXISTS (SELECT FROM pg_database WHERE datname = 'ss7_interceptor')\gexec

-- Connect to the database
\c ss7_interceptor

-- Grant permissions
GRANT ALL PRIVILEGES ON DATABASE ss7_interceptor TO ss7;
GRANT ALL ON SCHEMA public TO ss7;
GRANT CREATE ON SCHEMA public TO ss7;

-- Enable TimescaleDB on this database
-- (already done by CREATE EXTENSION IF NOT EXISTS timescaledb CASCADE in template1)

-- Create a function to automatically create monthly partitions
CREATE OR REPLACE FUNCTION create_monthly_partitions(
    parent_table TEXT,
    months_ahead INT DEFAULT 3
) RETURNS VOID AS $$
DECLARE
    start_ts TIMESTAMPTZ;
    end_ts TIMESTAMPTZ;
    partition_name TEXT;
BEGIN
    FOR i IN 0..months_ahead LOOP
        start_ts := (date_trunc('month', NOW()) + (i || ' months')::INTERVAL);
        end_ts := start_ts + INTERVAL '1 month';
        partition_name := parent_table || '_' || to_char(start_ts, 'YYYY_MM');

        IF NOT EXISTS (SELECT 1 FROM pg_class WHERE relname = partition_name) THEN
            EXECUTE format('CREATE TABLE %I PARTITION OF %I FOR VALUES FROM (%L) TO (%L)',
                partition_name, parent_table, start_ts, end_ts);
            RAISE NOTICE 'Created partition %', partition_name;
        END IF;
    END LOOP;
END;
$$ LANGUAGE plpgsql;

-- Create retention policy function
CREATE OR REPLACE FUNCTION add_retention_policies() RETURNS VOID AS $$
BEGIN
    -- Messages: 30 days
    PERFORM add_retention_policy('messages', INTERVAL '30 days', if_not_exists => TRUE);
    -- Signalling: 30 days
    PERFORM add_retention_policy('signalling', INTERVAL '30 days', if_not_exists => TRUE);
    -- OTP captures: 90 days
    PERFORM add_retention_policy('otp_captures', INTERVAL '90 days', if_not_exists => TRUE);
    -- Correlation events: 30 days
    PERFORM add_retention_policy('correlation_events', INTERVAL '30 days', if_not_exists => TRUE);
    -- System metrics: 7 days
    PERFORM add_retention_policy('system_metrics', INTERVAL '7 days', if_not_exists => TRUE);
    -- API audit: 1 year
    PERFORM add_retention_policy('api_audit', INTERVAL '365 days', if_not_exists => TRUE);
END;
$$ LANGUAGE plpgsql;

-- Create continuous aggregates for common queries
-- Hourly message counts per MSISDN
CREATE MATERIALIZED VIEW IF NOT EXISTS hourly_message_counts
WITH (timescaledb.continuous) AS
SELECT
    time_bucket('1 hour', ts) AS bucket,
    msisdn,
    tenant_id,
    COUNT(*) AS message_count,
    COUNT(*) FILTER (WHERE otp IS NOT NULL AND otp != '') AS otp_count
FROM messages
GROUP BY bucket, msisdn, tenant_id
WITH NO DATA;

-- Add continuous aggregate policy
SELECT add_continuous_aggregate_policy('hourly_message_counts',
    start_offset => INTERVAL '3 hours',
    end_offset => INTERVAL '1 hour',
    schedule_interval => INTERVAL '1 hour',
    if_not_exists => TRUE);

-- Daily OTP stats per tenant
CREATE MATERIALIZED VIEW IF NOT EXISTS daily_otp_stats
WITH (timescaledb.continuous) AS
SELECT
    time_bucket('1 day', ts) AS bucket,
    tenant_id,
    COUNT(*) AS total_otps,
    COUNT(DISTINCT msisdn) AS unique_subscribers,
    AVG(otp_score)::numeric(10,2) AS avg_score
FROM messages
WHERE otp IS NOT NULL AND otp != ''
GROUP BY bucket, tenant_id
WITH NO DATA;

SELECT add_continuous_aggregate_policy('daily_otp_stats',
    start_offset => INTERVAL '3 days',
    end_offset => INTERVAL '1 day',
    schedule_interval => INTERVAL '1 day',
    if_not_exists => TRUE);

-- Create indexes for performance
-- These will be created on each partition automatically
CREATE INDEX IF NOT EXISTS idx_messages_tenant_ts ON messages (tenant_id, ts DESC);
CREATE INDEX IF NOT EXISTS idx_signalling_tenant_ts ON signalling (tenant_id, ts DESC);
CREATE INDEX IF NOT EXISTS idx_otp_captures_tenant_ts ON otp_captures (tenant_id, ts DESC);
CREATE INDEX IF NOT EXISTS idx_correlation_tenant_ts ON correlation_events (tenant_id, ts DESC);
CREATE INDEX IF NOT EXISTS idx_api_audit_tenant_ts ON api_audit (tenant_id, ts DESC);

-- Grant permissions on all tables
GRANT ALL PRIVILEGES ON ALL TABLES IN SCHEMA public TO ss7;
GRANT ALL PRIVILEGES ON ALL SEQUENCES IN SCHEMA public TO ss7;
GRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA public TO ss7;

-- Set default privileges for future tables
ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT ALL ON TABLES TO ss7;
ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT ALL ON SEQUENCES TO ss7;
ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT EXECUTE ON FUNCTIONS TO ss7;