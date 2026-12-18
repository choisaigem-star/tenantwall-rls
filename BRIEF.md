# 需求洞察與產品交付簡報 — TenantWall RLS（2026-12-18）

## 1. 實時市場痛點與需求洞察（Phase 1）
- **痛點主題**：**AI 快速生成（Vibe-Coded）與成長型多租戶 SaaS 的 Postgres / Supabase RLS 隔離漏洞與 SOC 2 企業資安問卷驗證痛點**。
- **全網實時信號來源（2026-12）**：
  - **Reddit（r/SaaS、r/vibecoding、r/softwarearchitecture、r/developers）**：大量快速上線的 AI 生成 SaaS 在商轉資安盤點時暴露嚴重隔離風險——資料表未開啟 `ENABLE ROW LEVEL SECURITY`、遺漏 `FORCE ROW LEVEL SECURITY`、寬鬆 `USING (true)` 策略、缺少 `WITH CHECK` 寫入防護、客戶端或路由外洩 `SUPABASE_SERVICE_ROLE_KEY`，以及 API 直接信任 `req.body.tenant_id` 造成跨租戶 IDOR。
  - **Hacker News（2026-12 Show HN / Ask HN）**：**Show HN: Kuriko**、**Show HN: PgStack** 與 `Ask HN: Are you using your co-workers vibecoded tools?` 引爆多租戶資料庫權限隔離討論，安全工程師指出白箱 **Postgres RLS 邊界稽核** 需求暴增。
  - **Product Hunt（2026-12 資安／合規榜單）**：**Aikido Security**、**Vanta**、**Sprinto**、**Drata** 持續居高不下，中小 B2B SaaS 團隊在正式購買昂貴 GRC 平台前急需可立即產出給企業採購團隊的「RLS 隔離驗證＋安全證據包」。
- **需求強度分析**：**極高**（直擊簽下中大型企業客戶前的資安問卷卡點與零信任資料隔離剛需）。

## 2. 產品定義與白名單資產複用（Phase 2）
- **產品名稱**：**TenantWall RLS**（Postgres & Supabase Multi-Tenant RLS Isolation Auditor & Auto-Patch SQL Generator）
- **複用的白名單資產（僅唯讀參考 `E:\longrunB2B`）**：
  - `migration-engine-skills/rules/ast-detection-rules.json` 與 `schema-upgrade-rules.json`：複用聲明式規則目錄與安全 Schema 升級轉換模式，建構 10 條 Postgres RLS／API 隔離偵測規則（`rules/rls-detection-rules.json`）。
  - `migration-engine-skills/engine/src/codemod.ts` 與 `parity-verifier.ts`：複用「偵測 → 自動生成 SQL 補丁 → 套用後複審驗證」閉環架構。
  - `modern-migrated-app/backend/src/services/audit-service.ts`：複用 `GENESIS -> prev_hash -> entry_hash` 順序 SHA-256 雜湊鏈，為企業資安問卷／SOC 2 提供防竄改修復證據包。
  - `modern-migrated-app/frontend/src/index.css`：複用 `#090d16` 深色企業介面與 `.tabular-nums` 對齊樣式。
- **自動化測試驗證**：`node --test tests/tenantwall.test.mjs` **2/2 全部通過**（涵蓋 10 條漏洞檢出、一鍵生成加固 SQL 並複審從 `<=15` 分躍升至 `100/100`、CI 跨租戶滲透測試 SQL 生成、SHA-256 竄改偵測）。

## 3. 雲端交付連結（不使用 Vercel）
- **GitHub Pages 線上可互動 Demo**：https://choisaigem-star.github.io/tenantwall-rls/
- **GitHub 完整開源倉庫**：https://github.com/choisaigem-star/tenantwall-rls

## 4. 目標客戶觸達（12h 配額 3 / 3）
1. **Nile Postgres**（`support@thenile.dev`）：專為多租戶 B2B SaaS 打造的 Postgres 平台，與多租戶隔離矩陣及 CI 跨租戶滲透斷言高度契合。
2. **DBOS**（`contact@dbos.dev`）：2026-12 Show HN 熱門 Postgres 原生持久執行引擎，與 `SET LOCAL app.current_tenant_id` 交易級隔離及 SHA-256 稽核證據鏈高度互補。
3. **Aikido Security**（`hello@aikido.dev`）：Product Hunt 熱門開發者安全掃描平台，與「Vibe-Coded Supabase/Postgres RLS 一鍵修復 SQL 補丁」場景完全重疊。
