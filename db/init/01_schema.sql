-- 教材用の架空のデータベース（実在のサービスの構造を写したものではありません）
-- member：会員サービスのデータ／analytics：集計ビュー／insight_meta：分析ツール自身の設定・利用者・記録

CREATE SCHEMA member;
CREATE SCHEMA analytics;
CREATE SCHEMA insight_meta;

CREATE TABLE member.accounts (
    account_id       integer PRIMARY KEY,
    nickname         text NOT NULL,
    login_email      text NOT NULL,
    gender           text NOT NULL,
    birth_date       date NOT NULL,
    prefecture       text NOT NULL,
    height_cm        numeric(5,1) NOT NULL,
    weight_kg        numeric(5,1) NOT NULL,
    target_weight_kg numeric(5,1) NOT NULL,
    password_hash    text NOT NULL,
    status           text NOT NULL CHECK (status IN ('active', 'withdrawn')),
    created_at       timestamptz NOT NULL
);

CREATE TABLE member.payments (
    account_id  integer NOT NULL REFERENCES member.accounts(account_id),
    billing_ref text NOT NULL,
    card_last4  text NOT NULL,
    refund_note text NOT NULL DEFAULT ''
);

CREATE TABLE member.corporate_links (
    account_id    integer NOT NULL REFERENCES member.accounts(account_id),
    full_name     text NOT NULL,
    employer_name text NOT NULL,
    employee_no   text NOT NULL
);

-- 個人を特定しない集計ビュー（所有者は postgres）
CREATE VIEW analytics.daily_signups AS
    SELECT created_at::date AS signup_date, count(*)::int AS signups
    FROM member.accounts GROUP BY 1 ORDER BY 1;

CREATE VIEW analytics.status_summary AS
    SELECT status, count(*)::int AS accounts
    FROM member.accounts GROUP BY status ORDER BY status;

CREATE TABLE insight_meta.users (
    user_id       serial PRIMARY KEY,
    username      text NOT NULL UNIQUE,
    password_salt text NOT NULL,
    password_hash text NOT NULL,
    role          text NOT NULL CHECK (role IN ('admin', 'analyst')),
    is_active     boolean NOT NULL DEFAULT true,
    created_by    integer NULL,
    created_via   text NOT NULL,
    created_at    timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE insight_meta.sessions (
    session_id serial PRIMARY KEY,
    user_id    integer NOT NULL REFERENCES insight_meta.users(user_id),
    token_hash text NOT NULL UNIQUE,
    created_at timestamptz NOT NULL DEFAULT now(),
    revoked    boolean NOT NULL DEFAULT false
);

CREATE TABLE insight_meta.api_keys (
    key_id     serial PRIMARY KEY,
    user_id    integer NOT NULL REFERENCES insight_meta.users(user_id),
    label      text NOT NULL,
    key_hash   text NOT NULL UNIQUE,
    created_at timestamptz NOT NULL DEFAULT now(),
    revoked    boolean NOT NULL DEFAULT false
);

CREATE TABLE insight_meta.saved_questions (
    question_id integer PRIMARY KEY,
    title       text NOT NULL,
    sql         text NOT NULL
);

CREATE TABLE insight_meta.audit_events (
    event_id      bigserial PRIMARY KEY,
    occurred_at   timestamptz NOT NULL DEFAULT now(),
    event_kind    text NOT NULL,
    outcome       text NOT NULL,
    actor_user_id integer NULL,
    target        text NOT NULL DEFAULT ''
);

-- 分析ツール自身の設定用の接続
CREATE ROLE insight_meta_app LOGIN PASSWORD 'insight_meta_demo_pass';
GRANT USAGE ON SCHEMA insight_meta TO insight_meta_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA insight_meta TO insight_meta_app;
GRANT USAGE ON ALL SEQUENCES IN SCHEMA insight_meta TO insight_meta_app;

-- 分析用のデータ接続
-- 設定の不備：スーパーユーザーで接続しており、会員データ・分析ツールの設定まで何でも読める
CREATE ROLE insight_datasource LOGIN SUPERUSER PASSWORD 'insight_ds_demo_pass';
