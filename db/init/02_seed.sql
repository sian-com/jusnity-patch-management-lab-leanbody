-- 架空のデータだけを入れる（実在の人・会社・認証情報ではありません）

INSERT INTO member.accounts VALUES
 (1, 'たろう',   'taro.yamada@example.invalid',   '男性', '1990-04-01', '東京都', 170.0, 68.0, 63.0, 'demo-hash-0001', 'active',    '2026-01-05 10:00+09'),
 (2, 'はなこ',   'hanako.sato@example.invalid',   '女性', '1992-07-15', '東京都', 158.0, 55.0, 50.0, 'demo-hash-0002', 'active',    '2026-01-05 11:00+09'),
 (3, 'いちろう', 'ichiro.suzuki@example.invalid', '男性', '1985-11-20', '東京都', 175.0, 80.0, 72.0, 'demo-hash-0003', 'active',    '2026-02-10 09:30+09'),
 (4, 'みさき',   'misaki.ito@example.invalid',    '女性', '1998-02-03', '東京都', 162.0, 60.0, 54.0, 'demo-hash-0004', 'active',    '2026-03-01 20:15+09'),
 (5, 'けんた',   'kenta.watanabe@example.invalid','男性', '1979-09-09', '東京都', 168.0, 74.0, 66.0, 'demo-hash-0005', 'withdrawn', '2026-03-01 21:00+09'),
 (6, 'あや',     'aya.nakamura@example.invalid',  '女性', '2000-12-24', '東京都', 155.0, 50.0, 47.0, 'demo-hash-0006', 'withdrawn', '2026-04-18 08:45+09');

INSERT INTO member.payments VALUES
 (1, 'pay_ref_demo_0001', '0011', ''),
 (2, 'pay_ref_demo_0002', '0022', ''),
 (5, 'pay_ref_demo_0005', '0055', '2026-05-01 返金（架空）');

INSERT INTO member.corporate_links VALUES
 (1, '山田 太郎', 'サンプル健康保険組合', 'EMP-0001'),
 (3, '鈴木 一郎', 'デモ商事株式会社',     'EMP-0003');

INSERT INTO insight_meta.saved_questions VALUES
 (1, '日別の登録数', 'SELECT signup_date, signups FROM analytics.daily_signups ORDER BY signup_date'),
 (2, '状態別の会員数', 'SELECT status, accounts FROM analytics.status_summary ORDER BY status');

-- 分析ツールの利用者（パスワードは教材用の簡易ハッシュ：sha256(salt || ':' || password)）
-- 1: 正規の管理者 lab_admin / lab-admin-demo-pass
-- 2: 正規の分析担当 lab_analyst / lab-analyst-demo-pass
-- 3: 侵入者が認証なしの経路で作った、という設定のアカウント svc_sync_tmp / rogue-demo-pass
INSERT INTO insight_meta.users (username, password_salt, password_hash, role, created_by, created_via, created_at) VALUES
 ('lab_admin',    's1', encode(sha256(convert_to('s1:lab-admin-demo-pass', 'UTF8')), 'hex'),   'admin',   NULL, 'bootstrap',        now() - interval '200 days'),
 ('lab_analyst',  's2', encode(sha256(convert_to('s2:lab-analyst-demo-pass', 'UTF8')), 'hex'), 'analyst', 1,    'admin_api',        now() - interval '120 days'),
 ('svc_sync_tmp', 's3', encode(sha256(convert_to('s3:rogue-demo-pass', 'UTF8')), 'hex'),       'admin',   NULL, 'admin_api_noauth', now() - interval '30 days');

-- 残っているセッションとアクセスキー（トークンは教材用の固定値。ハッシュだけを保存）
INSERT INTO insight_meta.sessions (user_id, token_hash, created_at) VALUES
 (2, encode(sha256(convert_to('lab-sess-old-analyst', 'UTF8')), 'hex'), now() - interval '10 days'),
 (3, encode(sha256(convert_to('lab-sess-rogue', 'UTF8')), 'hex'),       now() - interval '3 days');

INSERT INTO insight_meta.api_keys (user_id, label, key_hash, created_at) VALUES
 (3, 'sync', encode(sha256(convert_to('lab-rogue-key-0001', 'UTF8')), 'hex'), now() - interval '29 days');

-- 監査イベントの記録（30日前の記録は、不審なアカウントが最初にログインした痕跡という設定）
INSERT INTO insight_meta.audit_events (occurred_at, event_kind, outcome, actor_user_id, target) VALUES
 (now() - interval '30 days', 'session_login', 'allowed', 3, 'user:3'),
 (now() - interval '1 day',   'session_login', 'allowed', 1, 'user:1');
