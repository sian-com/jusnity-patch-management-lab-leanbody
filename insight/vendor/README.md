# vendor/（受け取り済みのリリース）

`demo-insight` は、このラボのために作った**架空の分析ツール**です。実在する製品のコードや脆弱性を写したものではありません。

この中の各ディレクトリは「提供元から受け取ったリリース」という設定です。ラボでは提供元のコードを直接直さず、
どのリリースを動かすかを切り替えて更新します（`insight/Dockerfile` の `INSIGHT_VERSION`、`docker-compose.yml` の `build.args`）。

| リリース | 内容 |
|---|---|
| `demo_insight-1.4.2/` | 教材用の架空の勧告 `LAB-ADV-0001` の対象（`POST /api/admin/users` で管理者の確認が抜けている） |
| `demo_insight-1.4.3/` | `LAB-ADV-0001` を修正した版（変更点は `demo_insight-1.4.3/CHANGELOG.md`） |
