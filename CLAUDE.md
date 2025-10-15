# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

这个文件为 Claude Code (claude.ai/code) 提供在此代码库中工作的指导。

## 项目概述

Claude Relay Service 是一个功能完整的 AI API 中转服务，支持 Claude、Gemini 和 GLM（智谱AI）多平台。提供多账户管理、API Key 认证、代理配置和现代化 Web 管理界面。该服务作为客户端（如 SillyTavern、Claude Code、Gemini CLI）与 AI API 之间的中间件，提供认证、限流、监控等功能。

## 核心架构

### 关键架构概念

- **代理认证流**: 客户端用自建API Key → 验证 → 获取Claude账户OAuth token → 转发到Anthropic
- **Token管理**: 自动监控OAuth token过期并刷新，支持10秒提前刷新策略
- **代理支持**: 每个Claude账户支持独立代理配置，OAuth token交换也通过代理进行
- **数据加密**: 敏感数据（refreshToken, accessToken）使用AES加密存储在Redis

### 主要服务组件

- **claudeRelayService.js**: 核心代理服务，处理请求转发和流式响应
- **claudeAccountService.js**: Claude账户管理，OAuth token刷新和账户选择
- **geminiAccountService.js**: Gemini账户管理，Google OAuth token刷新和账户选择
- **glmAccountService.js**: GLM账户管理，API Key认证和账户配置
- **apiKeyService.js**: API Key管理，验证、限流和使用统计
- **oauthHelper.js**: OAuth工具，PKCE流程实现和代理支持
- **unifiedClaudeScheduler.js**: 统一的Claude账户调度器，支持专属绑定、粘性会话、优先级调度
- **unifiedGeminiScheduler.js**: 统一的Gemini账户调度器
- **unifiedGLMScheduler.js**: 统一的GLM账户调度器
- **unifiedOpenAIScheduler.js**: 统一的OpenAI账户调度器
- **sessionHelper.js**: 会话管理工具，生成会话哈希实现粘性会话
- **clientValidator.js**: 客户端验证器，支持User-Agent匹配和客户端限制

### 认证和代理流程

1. 客户端使用自建API Key（cr\_前缀格式）发送请求
2. authenticateApiKey中间件验证API Key有效性和速率限制
3. claudeAccountService自动选择可用Claude账户
4. 检查OAuth access token有效性，过期则自动刷新（使用代理）
5. 移除客户端API Key，使用OAuth Bearer token转发请求
6. 通过账户配置的代理发送到Anthropic API
7. 流式或非流式返回响应，记录使用统计

### OAuth集成

- **PKCE流程**: 完整的OAuth 2.0 PKCE实现，支持代理
- **自动刷新**: 智能token过期检测和自动刷新机制
- **代理支持**: OAuth授权和token交换全程支持代理配置
- **安全存储**: claudeAiOauth数据加密存储，包含accessToken、refreshToken、scopes

### 账户调度策略

- **专属账户绑定**: API Key可以绑定到特定的Claude/Gemini/OpenAI账户
- **粘性会话**: 基于会话哈希的账户绑定，同一对话使用同一账户
- **优先级调度**: 支持账户优先级设置（1-100，数字越小优先级越高）
- **智能选择**: 自动选择可用、未超额、状态正常的账户
- **账户类型**: 支持shared（共享）、dedicated（专属）、group（分组）三种类型

### 客户端验证系统

- **User-Agent匹配**: 通过User-Agent识别客户端类型
- **支持的客户端**: ClaudeCode（claude-cli）、GeminiCLI、CodexCLI
- **自定义验证器**: 每个客户端类型有独立的验证器（claudeCodeValidator.js等）
- **灵活配置**: API Key可以限制只允许特定客户端访问
- **日志记录**: 详细记录客户端验证成功/失败信息

### 多平台支持

- **Claude账户**: 支持Claude Code OAuth账户（claude平台）
- **Gemini账户**: 支持Google OAuth账户（gemini平台）
- **GLM账户**: 支持智谱AI API Key账户（glm平台）
- **OpenAI账户**: 支持OpenAI API Key账户（openai平台）
- **Azure OpenAI**: 支持Azure OpenAI服务（azure-openai平台）
- **AWS Bedrock**: 支持AWS Bedrock Claude服务（bedrock平台）
- **Claude Console**: 支持Claude Console账户（claude-console平台）

## 常用命令

### 基本开发命令

````bash
# 安装依赖和初始化
npm install
npm run setup                  # 生成配置和管理员凭据
npm run install:web           # 安装Web界面依赖

# 开发和运行
npm run dev                   # 开发模式（热重载）
npm start                     # 生产模式
npm test                      # 运行测试
npm run lint                  # 代码检查
npm run format                # 格式化代码（Prettier）

# 前端开发
npm run install:web           # 安装前端依赖
npm run build:web             # 构建前端生产版本
cd web/admin-spa && npm run dev  # 前端开发模式

# Docker部署
docker-compose up -d          # 推荐方式
docker-compose --profile monitoring up -d  # 包含监控

# 服务管理
npm run service:start:daemon  # 后台启动（推荐）
npm run service:status        # 查看服务状态
npm run service:logs          # 查看日志
npm run service:stop          # 停止服务

### 开发环境配置
必须配置的环境变量：
- `JWT_SECRET`: JWT密钥（32字符以上随机字符串）
- `ENCRYPTION_KEY`: 数据加密密钥（32字符固定长度）
- `REDIS_HOST`: Redis主机地址（默认localhost）
- `REDIS_PORT`: Redis端口（默认6379）
- `REDIS_PASSWORD`: Redis密码（可选）

初始化命令：
```bash
cp config/config.example.js config/config.js
cp .env.example .env
npm run setup  # 自动生成密钥并创建管理员账户
````

## Web界面功能

### OAuth账户添加流程

1. **基本信息和代理设置**: 配置账户名称、描述和代理参数
2. **OAuth授权**:
   - 生成授权URL → 用户打开链接并登录Claude Code账号
   - 授权后会显示Authorization Code → 复制并粘贴到输入框
   - 系统自动交换token并创建账户

### 核心管理功能

- **实时仪表板**: 系统统计、账户状态、使用量监控
- **API Key管理**: 创建、配额设置、使用统计查看
- **Claude账户管理**: OAuth账户添加、代理配置、状态监控
- **系统日志**: 实时日志查看，多级别过滤
- **主题系统**: 支持明亮/暗黑模式切换，自动保存用户偏好设置

## 重要端点

### API转发端点

- `POST /api/v1/messages` - Claude主要消息处理端点（支持流式）
- `POST /glm/v1/chat/completions` - GLM聊天完成端点（OpenAI兼容格式）
- `GET /api/v1/models` - 模型列表（兼容性）
- `GET /glm/v1/models` - GLM模型列表
- `GET /api/v1/usage` - 使用统计查询
- `GET /api/v1/key-info` - API Key信息

### OAuth管理端点

- `POST /admin/claude-accounts/generate-auth-url` - 生成OAuth授权URL（含代理）
- `POST /admin/claude-accounts/exchange-code` - 交换authorization code
- `POST /admin/claude-accounts` - 创建OAuth账户

### GLM管理端点

- `GET /admin/glm-accounts` - 获取所有GLM账户列表
- `POST /admin/glm-accounts` - 创建新的GLM账户
- `PUT /admin/glm-accounts/:accountId` - 更新GLM账户信息
- `DELETE /admin/glm-accounts/:accountId` - 删除GLM账户
- `POST /admin/glm-accounts/:accountId/test` - 测试GLM账户连接
- `PUT /admin/glm-accounts/:accountId/toggle-schedulable` - 切换账户可调度状态

### 系统端点

- `GET /health` - 健康检查
- `GET /web` - Web管理界面
- `GET /admin/dashboard` - 系统概览数据

## 故障排除

### OAuth相关问题

1. **代理配置错误**: 检查代理设置是否正确，OAuth token交换也需要代理
2. **授权码无效**: 确保复制了完整的Authorization Code，没有遗漏字符
3. **Token刷新失败**: 检查refreshToken有效性和代理配置

### Gemini Token刷新问题

1. **刷新失败**: 确保 refresh_token 有效且未过期
2. **错误日志**: 查看 `logs/token-refresh-error.log` 获取详细错误信息
3. **测试脚本**: 运行 `node scripts/test-gemini-refresh.js` 测试 token 刷新

### GLM集成问题

1. **API Key无效**: 检查智谱AI开放平台（https://open.bigmodel.cn）的API Key是否正确
2. **模型不支持**: 确认账户支持的模型列表，主要模型包括glm-4.5、glm-4.5-air、glm-4-flash等
3. **测试连接**: 使用Web界面的"测试连接"功能或运行 `node scripts/test-glm.js`
4. **代理配置**: GLM账户支持独立代理配置，确保代理设置正确
5. **定价计算**: GLM模型价格已硬编码到pricingService，使用中国人民币转美元汇率（1 CNY = 0.14 USD）

### 常见开发问题

1. **Redis连接失败**: 确认Redis服务运行，检查连接配置
2. **管理员登录失败**: 检查init.json同步到Redis，运行npm run setup
3. **API Key格式错误**: 确保使用cr\_前缀格式
4. **代理连接问题**: 验证SOCKS5/HTTP代理配置和认证信息

### 调试工具

- **日志系统**: Winston结构化日志，支持不同级别
- **CLI工具**: 命令行状态查看和管理
- **Web界面**: 实时日志查看和系统监控
- **健康检查**: /health端点提供系统状态

## 开发最佳实践

### 代码格式化要求

- **必须使用 Prettier 格式化所有代码**
- 后端代码（src/）：运行 `npx prettier --write <file>` 格式化
- 前端代码（web/admin-spa/）：已安装 `prettier-plugin-tailwindcss`，运行 `npx prettier --write <file>` 格式化
- 提交前检查格式：`npx prettier --check <file>`
- 格式化所有文件：`npm run format`

**Prettier配置规则**（.prettierrc）:
- 不使用分号（semi: false）
- 单引号（singleQuote: true）
- 每行最大100字符（printWidth: 100）
- 2空格缩进（tabWidth: 2）
- 不使用尾随逗号（trailingComma: none）
- 箭头函数总是使用括号（arrowParens: always）

### 前端开发特殊要求

- **响应式设计**: 必须兼容不同设备尺寸（手机、平板、桌面），使用 Tailwind CSS 响应式前缀（sm:、md:、lg:、xl:）
- **暗黑模式兼容**: 项目已集成完整的暗黑模式支持，所有新增/修改的UI组件都必须同时兼容明亮模式和暗黑模式
  - 使用 Tailwind CSS 的 `dark:` 前缀为暗黑模式提供样式
  - 文本颜色：`text-gray-700 dark:text-gray-200`
  - 背景颜色：`bg-white dark:bg-gray-800`
  - 边框颜色：`border-gray-200 dark:border-gray-700`
  - 状态颜色保持一致：`text-blue-500`、`text-green-600`、`text-red-500` 等
- **主题切换**: 使用 `stores/theme.js` 中的 `useThemeStore()` 来实现主题切换功能
- **玻璃态效果**: 保持现有的玻璃态设计风格，在暗黑模式下调整透明度和背景色
- **图标和交互**: 确保所有图标、按钮、交互元素在两种模式下都清晰可见且易于操作

### 代码修改原则

- 对现有文件进行修改时，首先检查代码库的现有模式和风格
- 尽可能重用现有的服务和工具函数，避免重复代码
- 遵循项目现有的错误处理和日志记录模式
- 敏感数据必须使用加密存储（参考 claudeAccountService.js 中的加密实现）

### 测试和质量保证

- 运行 `npm run lint` 进行代码风格检查（使用 ESLint）
- 运行 `npm test` 执行测试套件（Jest + SuperTest 配置）
- 在修改核心服务后，使用 CLI 工具验证功能：`npm run cli status`
- 检查日志文件 `logs/claude-relay-*.log` 确认服务正常运行
- 注意：当前项目缺少实际测试文件，建议补充单元测试和集成测试

### 开发工作流

- **功能开发**: 始终从理解现有代码开始，重用已有的服务和模式
- **调试流程**: 使用 Winston 日志 + Web 界面实时日志查看 + CLI 状态工具
- **代码审查**: 关注安全性（加密存储）、性能（异步处理）、错误处理
- **部署前检查**: 运行 lint → 测试 CLI 功能 → 检查日志 → Docker 构建

### 常见文件位置

- 核心服务逻辑：`src/services/` 目录
- 路由处理：`src/routes/` 目录
- 中间件：`src/middleware/` 目录
- 配置管理：`config/config.js`
- Redis 模型：`src/models/redis.js`
- 工具函数：`src/utils/` 目录
- 前端主题管理：`web/admin-spa/src/stores/theme.js`
- 前端组件：`web/admin-spa/src/components/` 目录
- 前端页面：`web/admin-spa/src/views/` 目录

### 重要架构决策

- 所有敏感数据（OAuth token、refreshToken）都使用 AES 加密存储在 Redis
- 每个 Claude 账户支持独立的代理配置，包括 SOCKS5 和 HTTP 代理
- API Key 使用哈希存储，支持 `cr_` 前缀格式
- 请求流程：API Key 验证 → 账户选择 → Token 刷新（如需）→ 请求转发
- 支持流式和非流式响应，客户端断开时自动清理资源

### 核心数据流和性能优化

- **哈希映射优化**: API Key 验证从 O(n) 优化到 O(1) 查找
- **智能 Usage 捕获**: 从 SSE 流中解析真实的 token 使用数据
- **多维度统计**: 支持按时间、模型、用户的实时使用统计
- **异步处理**: 非阻塞的统计记录和日志写入
- **原子操作**: Redis 管道操作确保数据一致性
- **LRU缓存**: 使用LRU缓存优化解密操作（lruCache.js）
  - 解密结果缓存：减少95%+的CPU占用
  - 加密密钥缓存：避免重复的scryptSync计算
  - 自动清理：定期清理过期缓存条目
  - 统计监控：支持命中率统计和性能分析

### 安全和容错机制

- **多层加密**: API Key 哈希 + OAuth Token AES 加密
- **零信任验证**: 每个请求都需要完整的认证链
- **优雅降级**: Redis 连接失败时的回退机制
- **自动重试**: 指数退避重试策略和错误隔离
- **资源清理**: 客户端断开时的自动清理机制

## 项目特定注意事项

### Redis 数据结构

- **API Keys**: `api_key:{id}` (详细信息) + `api_key_hash:{hash}` (快速查找)
- **Claude 账户**: `claude_account:{id}` (加密的 OAuth 数据)
- **Gemini 账户**: `gemini_account:{id}` (加密的 OAuth 数据)
- **GLM 账户**: `glm:account:{id}` (加密的 API Key 数据)
- **OpenAI 账户**: `openai_account:{id}` (加密的 API Key)
- **管理员**: `admin:{id}` + `admin_username:{username}` (用户名映射)
- **会话**: `session:{token}` (JWT 会话管理)
- **使用统计**: `usage:daily:{date}:{key}:{model}` (多维度统计)
- **系统信息**: `system_info` (系统状态缓存)
- **会话映射**: `session_account_mapping:{hash}` (粘性会话账户绑定)
- **GLM会话映射**: `unified_glm_session_mapping:{hash}` (GLM粘性会话)
- **并发控制**: `concurrency:{keyId}` (API Key并发限制)
- **速率限制**: `ratelimit:{keyId}:{window}` (速率限制计数器)

### 流式响应处理

- 支持 SSE (Server-Sent Events) 流式传输
- 自动从流中解析 usage 数据并记录
- 客户端断开时通过 AbortController 清理资源
- 错误时发送适当的 SSE 错误事件
- 支持 gzip 压缩传输，自动解压缩响应数据

### 会话管理（粘性会话）

- **会话哈希生成**: 基于对话内容生成唯一会话标识（sessionHelper.js）
- **账户绑定**: 同一会话的所有请求使用相同账户
- **自动清理**: 会话映射支持TTL，过期自动清理
- **跨请求保持**: 确保对话上下文的连续性和一致性
- **优先级**: 粘性会话优先级高于普通账户选择策略

### CLI 工具使用示例

```bash
# 创建新的 API Key
npm run cli keys create -- --name "MyApp" --limit 1000

# 查看系统状态
npm run cli status

# 管理 Claude 账户
npm run cli accounts list
npm run cli accounts refresh <accountId>

# 管理员操作
npm run cli admin create -- --username admin2
npm run cli admin reset-password -- --username admin
```

### 工具脚本

项目提供多个实用脚本（scripts/目录）：

- **setup.js**: 初始化配置和管理员账户
- **manage.js**: 服务进程管理（启动、停止、状态查看）
- **test-gemini-refresh.js**: 测试Gemini token刷新功能
- **test-pricing-fallback.js**: 测试价格降级机制
- **data-transfer-enhanced.js**: 数据导入导出工具（支持加密）
- **migrate-apikey-expiry.js**: API Key过期时间迁移脚本
- **update-model-pricing.js**: 更新模型价格数据

# important-instruction-reminders

Do what has been asked; nothing more, nothing less.
NEVER create files unless they're absolutely necessary for achieving your goal.
ALWAYS prefer editing an existing file to creating a new one.
NEVER proactively create documentation files (\*.md) or README files. Only create documentation files if explicitly requested by the User.
