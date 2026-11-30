# LinkSec·AutoTest AI — React 前端（v4.1.0，HeroUI v3）

HeroUI 开发最佳实践（强制规则）落地版本：React 19 + Tailwind CSS v4 + @heroui/react v3.2.8。

## 文档纪律（规则 0）

动手前先读包内文档：`node_modules/@heroui/react/docs/llms.txt`（当前版本索引）+ 对应组件页。详见 `AGENTS.md`。

## 开发

```bash
npm install
npm run dev          # http://localhost:5180，/api 代理到 LINKSEC_DEV_API（默认 127.0.0.1:15001）
```

## 构建

```bash
npm run build                          # 部署产物 → dist/（JS+CSS 分离，Nginx 托管）
LINKSEC_SINGLEFILE=1 npm run build     # 离线 demo → dist-demo/index.html（单文件，双击即开，内置演示数据回退）
```

## 规范合规要点

- **组件**：全部来自 `@heroui/react` barrel 导入，子组件点号写法（`Card.Header`、`Modal.Dialog`、`Switch.Content`…）；无原生 `<button>/<input>/<select>/<dialog>`。
- **颜色**：仅语义 token（accent/foreground/surface/overlay/border/danger/muted-foreground + 平台注册的 brand/matrix/risk-*/terminal-bg）；源码零裸色值（canvas 自绘层除外，属绘制常量）。
- **间距**：仅 Tailwind 刻度；任意值仅用于布局约束。
- **破坏性操作**：统一 `ConfirmDestructive`（AlertDialog 封装：遮罩/ESC 不关闭、动作命名）。
- **表单**：统一 `FormField` 原语（可见 label + 校验状态）；校验 `validationBehavior="aria"`。
- **图标**：仅从 `src/components/icons.jsx` 入口导入。
- **按钮文案**：「动词 + 对象」（保存更改/删除项目/创建扫描…）；加载态 `isPending`。
- **离线 demo**：API 网络失败自动回退 `src/demoData.js` 演示数据（结构同构）。

## 部署（Nginx）

```nginx
location / {
    root /var/www/linksec-react;   # 指向 dist/
    try_files $uri /index.html;
}
location /api/ {
    proxy_pass http://127.0.0.1:15001;
}
```
