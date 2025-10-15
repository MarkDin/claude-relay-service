const express = require('express')
const router = express.Router()
const logger = require('../utils/logger')
const { authenticateApiKey } = require('../middleware/auth')
const glmAccountService = require('../services/glmAccountService')
const { sendGLMRequest, handleStreamResponse, getAvailableModels } = require('../services/glmRelayService')
const crypto = require('crypto')
const unifiedGLMScheduler = require('../services/unifiedGLMScheduler')
const apiKeyService = require('../services/apiKeyService')

// 生成会话哈希
function generateSessionHash(req) {
  const sessionData = [
    req.headers['user-agent'],
    req.ip,
    req.headers['x-api-key']?.substring(0, 10)
  ]
    .filter(Boolean)
    .join(':')

  return crypto.createHash('sha256').update(sessionData).digest('hex')
}

// 检查 API Key 权限
function checkPermissions(apiKeyData, requiredPermission = 'glm') {
  const permissions = apiKeyData.permissions || 'all'
  return permissions === 'all' || permissions === requiredPermission
}

// GLM 聊天完成端点
router.post('/v1/chat/completions', authenticateApiKey, async (req, res) => {
  const startTime = Date.now()

  try {
    const apiKeyData = req.apiKey

    // 检查权限
    if (!checkPermissions(apiKeyData, 'glm')) {
      return res.status(403).json({
        error: {
          message: 'This API key does not have permission to access GLM',
          type: 'permission_denied'
        }
      })
    }

    // 提取请求参数
    const {
      messages,
      model = 'glm-4.6',
      temperature = 0.7,
      max_tokens = 4096,
      stream = false,
      top_p
    } = req.body

    // 验证必需参数
    if (!messages || !Array.isArray(messages) || messages.length === 0) {
      return res.status(400).json({
        error: {
          message: 'Messages array is required',
          type: 'invalid_request_error'
        }
      })
    }

    // 生成会话哈希用于粘性会话
    const sessionHash = generateSessionHash(req)

    // 使用统一调度选择可用的 GLM 账户
    let accountId
    try {
      const schedulerResult = await unifiedGLMScheduler.selectAccountForApiKey(
        apiKeyData,
        sessionHash,
        model
      )
      accountId = schedulerResult.accountId
    } catch (schedulerError) {
      logger.error(`GLM account selection failed for API key ${apiKeyData.id}:`, schedulerError)
      return res.status(503).json({
        error: {
          message: 'No available GLM accounts',
          type: 'service_unavailable',
          details: schedulerError.message
        }
      })
    }

    // 获取账户信息
    const account = await glmAccountService.getAccount(accountId)
    if (!account) {
      return res.status(500).json({
        error: {
          message: 'Failed to retrieve GLM account',
          type: 'internal_error'
        }
      })
    }

    logger.info(
      `📤 Processing GLM request for API key: ${apiKeyData.name}, account: ${account.name} (${accountId}), model: ${model}, stream: ${stream}`
    )

    // 准备请求选项
    const options = {
      temperature,
      max_tokens,
      stream,
      top_p
    }

    // 发送请求到 GLM
    const response = await sendGLMRequest(messages, model, options, account.apiKey, account.proxy)

    // 处理响应
    if (stream) {
      // 流式响应
      res.setHeader('Content-Type', 'text/event-stream')
      res.setHeader('Cache-Control', 'no-cache')
      res.setHeader('Connection', 'keep-alive')

      // 处理流式数据
      try {
        for await (const chunk of handleStreamResponse(
          response,
          model,
          apiKeyData.id,
          accountId
        )) {
          res.write(chunk)
        }
        res.end()

        const duration = Date.now() - startTime
        logger.success(
          `✅ GLM stream request completed in ${duration}ms for API key: ${apiKeyData.name}`
        )
      } catch (streamError) {
        logger.error('GLM stream error:', streamError)
        if (!res.headersSent) {
          res.status(500).json({
            error: {
              message: 'Stream processing error',
              type: 'internal_error',
              details: streamError.message
            }
          })
        }
      }
    } else {
      // 非流式响应
      const data = response.data

      // 记录使用统计
      if (data.usage) {
        await apiKeyService.recordUsage(apiKeyData.id, model, data.usage, accountId)
      }

      res.json(data)

      const duration = Date.now() - startTime
      logger.success(
        `✅ GLM request completed in ${duration}ms for API key: ${apiKeyData.name}, tokens: ${data.usage?.total_tokens || 'N/A'}`
      )
    }
  } catch (error) {
    const duration = Date.now() - startTime
    logger.error(`❌ GLM request failed after ${duration}ms:`, error)

    // 处理 GLM API 错误
    if (error.response?.data) {
      return res.status(error.response.status || 500).json({
        error: error.response.data.error || {
          message: error.response.data.message || 'GLM API error',
          type: 'api_error'
        }
      })
    }

    // 其他错误
    return res.status(500).json({
      error: {
        message: error.message || 'Internal server error',
        type: 'internal_error'
      }
    })
  }
})

// 获取模型列表
router.get('/v1/models', authenticateApiKey, async (req, res) => {
  try {
    const apiKeyData = req.apiKey

    if (!checkPermissions(apiKeyData, 'glm')) {
      return res.status(403).json({
        error: {
          message: 'This API key does not have permission to access GLM',
          type: 'permission_denied'
        }
      })
    }

    const models = await getAvailableModels()
    res.json(models)
  } catch (error) {
    logger.error('Failed to get GLM models:', error)
    res.status(500).json({
      error: {
        message: 'Failed to retrieve models',
        type: 'internal_error'
      }
    })
  }
})

module.exports = router