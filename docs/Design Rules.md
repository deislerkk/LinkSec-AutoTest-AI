# 前端设计规范

## 项目配置
- 使用 HeroUI React 进行前端开发
- 新建 web 目录作为新的前端目录

## 辅助工具
- 阅读：https://heroui.com/en/docs/react/getting-started/cli 来获取使用说明
- 项目的组件安装必须使用 heroui cli 来处理

## 开发规范
- 开发之前必须阅读开发设计规范文档：docs/DESIGN.md
- 开发中必须直接复制组件来使用，不能自己写，文档参考如下：
  核心文档：
      https://heroui.com/react/llms.txt：React 文档的快速参考索引
      https://heroui.com/react/llms-full.txt：完整的 HeroUI React 文档
  适用于上下文窗口有限的场景：
      https://heroui.com/react/llms-components.txt：仅包含组件文档
      https://heroui.com/react/llms-patterns.txt：常见模式与代码片段
  全平台：
      https://heroui.com/llms.txt：快速参考索引（React + Native）
      https://heroui.com/llms-full.txt：完整文档（React + Native）
      https://heroui.com/llms-components.txt：全部组件文档
      https://heroui.com/llms-patterns.txt：全部模式与代码片段
- 如果 HeroUI React 原生组件无法实现业务功能，向我提出引进组件的详情，批准后再引入

## 设计风格
- 设计参考模板：https://heroui.com/cn/themes?template=dashboard
- 根据人因交互最佳实践逻辑来设计
- 禁止使用emoji，禁止使用渐变色
- 统一shadcn动作行字重和身份行标签尺寸的设计

## 业务要求
- 根据后端业务流程开发前端，禁止脱离业务流程开发前端
- 前端测试使用playwright-cli，禁止使用playwright；playwright-cli直接使用即可，不需要任何配置
- 网络问题，使用代理：http://10.10.33.9:7897
- 测试需要限制资源，不要导致机器卡死
- 改动后运行：/impeccable document 更新文档，避免下次 review 继续被过期文档误导
- 修改完成后提交git
- 完成后关闭所有的服务端口，重新编译前端代码，重新开启前端开发预览，端口7000