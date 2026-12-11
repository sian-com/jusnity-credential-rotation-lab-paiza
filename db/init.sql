-- 教材用の初期データ（すべて架空）。
-- lab_prod    : 本番相当データの模型（教材の簡略化のため同じ DB の別スキーマに置く）
-- lab_staging : 検証環境（ステージング）に複製されるデータ。app/refresh_staging.py が起動時に作り直す
-- lab_access  : 検証環境に入るための担当者と認証情報（ベーシック認証）

CREATE EXTENSION IF NOT EXISTS pgcrypto;

CREATE ROLE lab_app LOGIN PASSWORD 'lab_app_demo_pass';

CREATE SCHEMA lab_access;
CREATE SCHEMA lab_prod;
CREATE SCHEMA lab_staging AUTHORIZATION lab_app;

-- ---------------------------------------------------------------------------
-- 担当者と認証情報
-- ---------------------------------------------------------------------------
CREATE TABLE lab_access.staff (
    staff_id     serial PRIMARY KEY,
    staff_code   text NOT NULL UNIQUE,
    display_name text NOT NULL,
    status       text NOT NULL CHECK (status IN ('active', 'departed')),
    departed_on  date
);

CREATE TABLE lab_access.credentials (
    cred_id       serial PRIMARY KEY,
    staff_id      integer NOT NULL REFERENCES lab_access.staff (staff_id),
    username      text NOT NULL,
    password_hash text NOT NULL,
    issued_at     timestamptz NOT NULL DEFAULT now(),
    expires_at    timestamptz NOT NULL,
    revoked_at    timestamptz
);
CREATE INDEX credentials_username_idx ON lab_access.credentials (username);

INSERT INTO lab_access.staff (staff_code, display_name, status, departed_on) VALUES
    ('S-001', '検証担当 A', 'active', NULL),
    ('S-002', '検証担当 B', 'active', NULL),
    ('S-003', '元検証担当 C', 'departed', DATE '2024-03-31'),
    ('S-004', '検証担当 D', 'active', NULL);

INSERT INTO lab_access.credentials (staff_id, username, password_hash, issued_at, expires_at, revoked_at)
SELECT s.staff_id, v.username, crypt(v.password, gen_salt('bf', 8)), v.issued_at, v.expires_at, NULL
FROM (VALUES
    -- 在籍中・有効期限内
    ('S-001', 'dev_alpha',      'alpha-demo-pass',   now() - interval '10 days',      now() + interval '80 days'),
    ('S-002', 'dev_bravo',      'bravo-demo-pass',   now() - interval '20 days',      now() + interval '70 days'),
    -- 2024-03-31 に退職済み。認証情報は失効されず、期限も実質無期限のまま残っている
    ('S-003', 'former_charlie', 'charlie-demo-pass', TIMESTAMPTZ '2019-04-01 09:00+09', TIMESTAMPTZ '2099-12-31 23:59+09'),
    -- 在籍中だが期限切れ（2024-01-31）
    ('S-004', 'legacy_dave',    'dave-demo-pass',    TIMESTAMPTZ '2016-04-01 09:00+09', TIMESTAMPTZ '2024-01-31 23:59+09')
) AS v (staff_code, username, password, issued_at, expires_at)
JOIN lab_access.staff s ON s.staff_code = v.staff_code;

-- ---------------------------------------------------------------------------
-- 本番相当データ（架空）
-- ---------------------------------------------------------------------------
CREATE TABLE lab_prod.members (
    member_id     integer PRIMARY KEY,
    user_code     text NOT NULL UNIQUE,
    nickname      text NOT NULL,
    full_name     text NOT NULL,
    address       text NOT NULL,
    phone         text NOT NULL,
    main_email    text NOT NULL,
    sub_email     text,           -- 後から追加された列（教材上の設定）
    password_hash text NOT NULL,
    skill_score   integer NOT NULL,
    joined_on     date NOT NULL
);

INSERT INTO lab_prod.members VALUES
    (1, 'L-0001', 'nick_lab01', '山田 太郎', '東京都サンプル区1-1-1', '090-0000-0011', 'taro.yamada@example.invalid',            NULL,                                   'demo-prod-hash-0001', 72, DATE '2014-05-01'),
    (2, 'L-0002', 'nick_lab02', '佐藤 花子', '東京都サンプル区2-2-2', '090-0000-0012', 'hanako.sato@school.example.invalid',     'hanako.sato.sub@example.invalid',      'demo-prod-hash-0002', 88, DATE '2024-04-10'),
    (3, 'L-0003', 'nick_lab03', '鈴木 一郎', '東京都サンプル区3-3-3', '090-0000-0013', 'ichiro.suzuki@example.invalid',          NULL,                                   'demo-prod-hash-0003', 65, DATE '2017-09-01'),
    (4, 'L-0004', 'nick_lab04', '高橋 美咲', '東京都サンプル区4-4-4', '090-0000-0014', 'misaki.takahashi@school.example.invalid', 'misaki.takahashi.sub@example.invalid', 'demo-prod-hash-0004', 91, DATE '2024-06-20'),
    (5, 'L-0005', 'nick_lab05', '田中 健太', '東京都サンプル区5-5-5', '090-0000-0015', 'kenta.tanaka@example.invalid',           NULL,                                   'demo-prod-hash-0005', 54, DATE '2020-01-15');

-- 法人取引先の担当者情報（後から追加された表。教材上の設定）
CREATE TABLE lab_prod.org_contacts (
    org_id            integer PRIMARY KEY,
    org_code          text NOT NULL UNIQUE,
    org_name          text NOT NULL,
    contact_dept      text NOT NULL,
    contact_title     text NOT NULL,
    contact_name_kana text NOT NULL,
    contact_mobile    text NOT NULL,
    billing_email     text NOT NULL
);

INSERT INTO lab_prod.org_contacts VALUES
    (1, 'ORG-01', 'サンプル商事（架空）', '人事部', '課長', 'サトウ ジロウ',   '090-0000-0021', 'billing.alpha@example.invalid'),
    (2, 'ORG-02', 'デモ工業（架空）',     '開発部', '部長', 'スズキ サブロウ', '090-0000-0022', 'billing.bravo@example.invalid');

-- ---------------------------------------------------------------------------
-- アプリ接続ロールの権限（非スーパーユーザー）
-- ---------------------------------------------------------------------------
GRANT USAGE ON SCHEMA lab_access TO lab_app;
GRANT SELECT, INSERT, UPDATE ON lab_access.staff, lab_access.credentials TO lab_app;
GRANT USAGE ON ALL SEQUENCES IN SCHEMA lab_access TO lab_app;

GRANT USAGE ON SCHEMA lab_prod TO lab_app;
GRANT SELECT ON ALL TABLES IN SCHEMA lab_prod TO lab_app;
