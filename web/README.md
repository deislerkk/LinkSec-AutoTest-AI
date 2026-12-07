# LinkSec·AutoTest AI — Web 前端（HeroUI v3）

这是 LinkSec·AutoTest AI 的新前端，按 `docs/Design Rules.md` 使用 **HeroUI React v3** 重建，
取代旧版单文件 `frontend/public/index.html`。

## 技术栈

- Vite 8 + React 19 + TypeScript（strict）
- Tailwind CSS v4 + `@heroui/styles`（HeroUI 默认主题，仅浅色）
- HeroUI `@heroui/react` 3.x（全部组件来自官方包，无 fork）
- 图标：`@gravity-ui/icons`（HeroUI 官方文档示例同款图标库，按需 tree-shaking）
- 字体：Inter Variable 通过 `@fontsource-variable/inter` 本地打包（离线可用，无 CDN 依赖）

## 开发

```bash
cd web
npm install
npm run dev          # http://127.0.0.1:7000
```

- `/api` 由 Vite dev server 代理到 Go 后端 `http://127.0.0.1:15001`（可在 `vite.config.ts` 调整）。
- 后端启动（仓库根目录）：

```bash
cd goserver && go build -o ../.scratch/bin/linksec-server ./cmd/linksec
cd .. && LINKSEC_GO_ADDR=127.0.0.1:15001 LINKSEC_DB=./.scratch/data/linksec-go.db ./.scratch/bin/linksec-server
```

- 默认管理员 `admin / admin123`，首次登录强制改密。

## 构建

```bash
cd web
npm run build        # tsc 类型检查 + vite build → web/dist
npm run preview      # 用产物在 7000 端口预览
```

生产部署：Nginx 将站点根目录指向 `web/dist`，并将 `/api/` 反代到 Go 后端；
历史部署脚本（`deploy-*`、`docker/`）仍指向旧单文件前端，切换时按此替换静态目录。

## 代码结构

```
src/
  app/            路由、Provider、控制台壳（Topbar/Sidebar/Statusbar）、登录与改密
  components/ui/  共享 UI 原语（PageHeader/Panel/DataTable/Chips/ModalShell/…）
  lib/            API 客户端、认证/设置/全局状态、格式化、枚举中文映射、hooks
  features/       按业务域划分的页面（dashboard/projects/scans/…，路由懒加载）
  styles/         Tailwind + HeroUI 主题入口与基础样式
```

## 设计契约

- `docs/DESIGN.md`：HeroUI 默认主题（视觉实现契约）。
- `docs/Design Rules.md`：项目前端规范（HeroUI、web 目录、用 heroui CLI 管理组件安装、禁 emoji/渐变、人因交互、playwright-cli 测试）。
- 根目录 `DESIGN.md`：由 `/impeccable document` 从已建成界面生成的当前设计系统记录。
