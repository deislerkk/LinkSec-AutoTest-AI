# AGENTS.md — HeroUI 使用纪律（强制）

Before using a HeroUI component, read `node_modules/@heroui/react/docs/llms.txt`
and the page it links for that component. Do not rely on HeroUI v2 knowledge.

- v3 has no provider; components are compound（`Card.Header` 点号写法）。
- Styles: `@import "tailwindcss";` 在前，`@import "@heroui/styles";` 在后。
- 颜色只用语义 token（accent/foreground/surface/overlay/border/danger 等），禁止 hex/rgb/任意值。
- 间距只用 Tailwind 刻度；按钮文案用「动词 + 对象」；加载态用 `isPending`。
- 图标只从 `src/components/icons.jsx` 导入；破坏性操作用 `ConfirmDestructive`；
  表单控件必须包裹在 `FormField` 中且带可见 label。
