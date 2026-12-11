-- [4] 侵害後の後始末（教材の範囲：初期化のときに1回だけ適用する手順。定期の仕組みではありません）
-- 02_seed.sql の「侵入を受けた後の状態」に対して、次の順で後始末をする。

-- 1) 認証なしの経路で作られたアカウントを無効にする
UPDATE insight_meta.users SET is_active = false WHERE created_via = 'admin_api_noauth';

-- 2) 無効にしたアカウントのアクセスキーを失効させる
UPDATE insight_meta.api_keys SET revoked = true
 WHERE user_id IN (SELECT user_id FROM insight_meta.users WHERE NOT is_active);

-- 3) 全セッションを失効させる（正規の利用者もログインし直す）
UPDATE insight_meta.sessions SET revoked = true;

-- 4) 後始末をしたことを監査の記録に残す（30日前の痕跡は消さない）
INSERT INTO insight_meta.audit_events (event_kind, outcome, actor_user_id, target) VALUES
 ('incident_cleanup', 'applied', NULL, 'accounts:noauth,keys,sessions');
