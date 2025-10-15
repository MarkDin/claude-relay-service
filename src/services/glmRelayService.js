const axios = require('axios')
const ProxyHelper = require('../utils/proxyHelper')
const logger = require('../utils/logger')
const config = require('../../config/config')
const apiKeyService = require('./apiKeyService')

// GLM API 配置
const GLM_API_BASE = 'https://open.bigmodel.cn/api/paas/v4'
const DEFAULT_MODEL = 'glm-4.5'

// 创建代理 agent
function createProxyAgent(proxyConfig) {
  return ProxyHelper.createProxyAgent(proxyConfig)
}

// 转换 OpenAI 消息格式到 GLM 格式（GLM 兼容 OpenAI 格式，无需转换）
function convertMessagesToGLM(messages) {
  // GLM API 兼容 OpenAI 格式，直接返回
  return messages
}

// 转换 GLM 响应到 OpenAI 格式
function convertGLMResponse(glmResponse, model, stream = false) {
  if (stream) {
    // 流式响应
    const choice = glmResponse.choices?.[0]
    if (!choice) {
      return null
    }

    return {
      id: glmResponse.id || `chatcmpl-${Date.now()}`,
      object: 'chat.completion.chunk',
      created: glmResponse.created || Math.floor(Date.now() / 1000),
      model,
      choices: [
        {
          index: 0,
          delta: choice.delta || {},
          finish_reason: choice.finish_reason || null
        }
      ]
    }
  } else {
    // 非流式响应
    const choice = glmResponse.choices?.[0]
    if (!choice) {
      throw new Error('No response from GLM')
    }

    const usage = glmResponse.usage || {
      prompt_tokens: 0,
      completion_tokens: 0,
      total_tokens: 0
    }

    return {
      id: glmResponse.id || `chatcmpl-${Date.now()}`,
      object: 'chat.completion',
      created: glmResponse.created || Math.floor(Date.now() / 1000),
      model,
      choices: [
        {
          index: 0,
          message: choice.message || { role: 'assistant', content: '' },
          finish_reason: choice.finish_reason || 'stop'
        }
      ],
      usage
    }
  }
}

// 处理流式响应
async function* handleStreamResponse(response, model, apiKeyId, accountId = null) {
  let buffer = ''
  let totalUsage = {
    prompt_tokens: 0,
    completion_tokens: 0,
    total_tokens: 0
  }

  try {
    for await (const chunk of response.data) {
      buffer += chunk.toString()

      // 处理 SSE 格式的数据
      const lines = buffer.split('\n')
      buffer = lines.pop() || ''

      for (const line of lines) {
        if (!line.trim()) {
          continue
        }

        // 处理 SSE 格式: "data: {...}"
        let jsonData = line
        if (line.startsWith('data: ')) {
          jsonData = line.substring(6).trim()
        }

        if (!jsonData || jsonData === '[DONE]') {
          continue
        }

        try {
          const data = JSON.parse(jsonData)

          // 更新使用量统计
          if (data.usage) {
            totalUsage = data.usage
          }

          // 转换并发送响应
          const openaiResponse = convertGLMResponse(data, model, true)
          if (openaiResponse) {
            yield `data: ${JSON.stringify(openaiResponse)}\n\n`
          }
        } catch (parseError) {
          logger.warn('Failed to parse GLM stream data:', parseError.message)
        }
      }
    }

    // 发送结束标记
    yield 'data: [DONE]\n\n'

    // 记录使用统计
    if (totalUsage.total_tokens > 0 && apiKeyId) {
      await apiKeyService.recordUsage(apiKeyId, model, totalUsage, accountId)
    }
  } catch (error) {
    logger.error('GLM stream response error:', error)
    throw error
  }
}

// 发送 GLM 请求
async function sendGLMRequest(messages, model, options, apiKey, proxyConfig = null) {
  try {
    const apiUrl = config.glm?.apiUrl || GLM_API_BASE
    const url = `${apiUrl}/chat/completions`

    // 准备请求数据
    const requestData = {
      model: model || DEFAULT_MODEL,
      messages: convertMessagesToGLM(messages),
      temperature: options.temperature !== undefined ? options.temperature : 0.7,
      stream: options.stream || false
    }

    // 添加可选参数
    if (options.max_tokens) {
      requestData.max_tokens = options.max_tokens
    }
    if (options.top_p !== undefined) {
      requestData.top_p = options.top_p
    }

    // 准备代理
    let proxyAgent = null
    if (proxyConfig) {
      proxyAgent = createProxyAgent(proxyConfig)
      logger.info(`🌐 Using proxy for GLM request: ${ProxyHelper.getProxyDescription(proxyConfig)}`)
    }

    // 发送请求
    const axiosConfig = {
      headers: {
        Authorization: `Bearer ${apiKey}`,
        'Content-Type': 'application/json'
      },
      httpsAgent: proxyAgent,
      httpAgent: proxyAgent,
      timeout: config.glm?.timeout || 60000
    }

    if (options.stream) {
      axiosConfig.responseType = 'stream'
    }

    logger.info(
      `📤 Sending GLM request: model=${requestData.model}, stream=${requestData.stream}`
    )

    const response = await axios.post(url, requestData, axiosConfig)

    return response
  } catch (error) {
    logger.error('GLM request error:', error.response?.data || error.message)
    throw error
  }
}

// 获取可用模型列表
async function getAvailableModels() {
  // GLM 支持的模型列表
  return {
    object: 'list',
    data: [
      {
        id: 'glm-4.5',
        object: 'model',
        created: 1699920000,
        owned_by: 'zhipuai'
      },
      {
        id: 'glm-4.5-air',
        object: 'model',
        created: 1699920000,
        owned_by: 'zhipuai'
      },
      {
        id: 'glm-4-long',
        object: 'model',
        created: 1699920000,
        owned_by: 'zhipuai'
      },
      {
        id: 'glm-4-flash',
        object: 'model',
        created: 1699920000,
        owned_by: 'zhipuai'
      },
      {
        id: 'glm-4',
        object: 'model',
        created: 1699920000,
        owned_by: 'zhipuai'
      }
    ]
  }
}

module.exports = {
  sendGLMRequest,
  handleStreamResponse,
  convertGLMResponse,
  getAvailableModels
}