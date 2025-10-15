const redisClient = require('../models/redis')
const { v4: uuidv4 } = require('uuid')
const crypto = require('crypto')
const axios = require('axios')
const ProxyHelper = require('../utils/proxyHelper')
const config = require('../../config/config')
const logger = require('../utils/logger')
const { maskToken } = require('../utils/tokenMask')
const LRUCache = require('../utils/lruCache')

// 加密相关常量
const ALGORITHM = 'aes-256-cbc'
const ENCRYPTION_SALT = 'glm-account-salt'
const IV_LENGTH = 16

// 🚀 性能优化：缓存派生的加密密钥，避免每次重复计算
// scryptSync 是 CPU 密集型操作，缓存可以减少 95%+ 的 CPU 占用
let _encryptionKeyCache = null

// 🔄 解密结果缓存，提高解密性能
const decryptCache = new LRUCache(500)

// 生成加密密钥
function generateEncryptionKey() {
  if (!_encryptionKeyCache) {
    _encryptionKeyCache = crypto.scryptSync(config.security.encryptionKey, ENCRYPTION_SALT, 32)
    logger.info('🔑 GLM encryption key derived and cached for performance optimization')
  }
  return _encryptionKeyCache
}

// GLM 账户键前缀
const GLM_ACCOUNT_KEY_PREFIX = 'glm_account:'
const SHARED_GLM_ACCOUNTS_KEY = 'shared_glm_accounts'
const ACCOUNT_SESSION_MAPPING_PREFIX = 'glm_session_account_mapping:'

// 加密函数
function encrypt(text) {
  if (!text) {
    return ''
  }
  const key = generateEncryptionKey()
  const iv = crypto.randomBytes(IV_LENGTH)
  const cipher = crypto.createCipheriv(ALGORITHM, key, iv)
  let encrypted = cipher.update(text)
  encrypted = Buffer.concat([encrypted, cipher.final()])
  return `${iv.toString('hex')}:${encrypted.toString('hex')}`
}

// 解密函数
function decrypt(text) {
  if (!text || text === '') {
    return ''
  }

  // 检查是否是有效的加密格式
  if (text.length < 33 || text.charAt(32) !== ':') {
    logger.warn('Invalid encrypted text format for GLM account', {
      textLength: text ? text.length : 0
    })
    return ''
  }

  // 🎯 检查缓存
  const cacheKey = crypto.createHash('sha256').update(text).digest('hex')
  const cached = decryptCache.get(cacheKey)
  if (cached !== undefined) {
    return cached
  }

  try {
    const key = generateEncryptionKey()
    const ivHex = text.substring(0, 32)
    const encryptedHex = text.substring(33)

    const iv = Buffer.from(ivHex, 'hex')
    const encryptedText = Buffer.from(encryptedHex, 'hex')
    const decipher = crypto.createDecipheriv(ALGORITHM, key, iv)
    let decrypted = decipher.update(encryptedText)
    decrypted = Buffer.concat([decrypted, decipher.final()])
    const result = decrypted.toString()

    // 💾 存入缓存（5分钟过期）
    decryptCache.set(cacheKey, result, 5 * 60 * 1000)

    return result
  } catch (error) {
    logger.error('GLM account decryption error:', error)
    return ''
  }
}

// 🧹 定期清理缓存（每10分钟）
setInterval(
  () => {
    decryptCache.cleanup()
    logger.info('🧹 GLM decrypt cache cleanup completed', decryptCache.getStats())
  },
  10 * 60 * 1000
)

// 创建 GLM 账户
async function createAccount(options = {}) {
  const {
    name = 'Unnamed GLM Account',
    description = '',
    apiKey = '',
    proxy = null,
    isActive = true,
    accountType = 'shared',
    priority = 50,
    schedulable = true,
    supportedModels = []
  } = options

  if (!apiKey) {
    throw new Error('API Key is required for GLM account')
  }

  const accountId = uuidv4()

  const accountData = {
    id: accountId,
    name,
    description,
    apiKey: encrypt(apiKey),
    proxy: proxy ? JSON.stringify(proxy) : '',
    isActive: String(isActive),
    accountType,
    platform: 'glm',
    priority: String(priority),
    schedulable: String(schedulable),
    supportedModels: JSON.stringify(supportedModels || []),
    createdAt: new Date().toISOString(),
    lastUsedAt: '',
    status: 'active',
    errorMessage: ''
  }

  // 保存到 Redis
  const client = redisClient.getClientSafe()
  await client.hSet(GLM_ACCOUNT_KEY_PREFIX + accountId, accountData)

  // 如果是共享账户，添加到共享列表
  if (accountType === 'shared') {
    await client.sAdd(SHARED_GLM_ACCOUNTS_KEY, accountId)
  }

  logger.success(`🎯 Created GLM account: ${name} (${accountId})`)

  return {
    id: accountId,
    name,
    description,
    accountType,
    platform: 'glm',
    priority,
    schedulable,
    supportedModels,
    createdAt: accountData.createdAt
  }
}

// 获取账户信息
async function getAccount(accountId) {
  try {
    const client = redisClient.getClientSafe()
    const accountData = await client.hGetAll(GLM_ACCOUNT_KEY_PREFIX + accountId)

    if (!accountData || Object.keys(accountData).length === 0) {
      return null
    }

    // 解密 API Key
    const decryptedApiKey = decrypt(accountData.apiKey)

    return {
      ...accountData,
      apiKey: decryptedApiKey,
      proxy: accountData.proxy ? JSON.parse(accountData.proxy) : null,
      supportedModels: accountData.supportedModels
        ? JSON.parse(accountData.supportedModels)
        : []
    }
  } catch (error) {
    logger.error(`Failed to get GLM account ${accountId}:`, error)
    return null
  }
}

// 获取所有账户
async function getAllAccounts() {
  try {
    const client = redisClient.getClientSafe()
    const keys = await client.keys(GLM_ACCOUNT_KEY_PREFIX + '*')

    const accounts = []
    for (const key of keys) {
      const accountId = key.replace(GLM_ACCOUNT_KEY_PREFIX, '')
      const account = await getAccount(accountId)
      if (account) {
        // 屏蔽完整的 API Key，只显示前后几位
        account.apiKey = maskToken(account.apiKey)
        accounts.push(account)
      }
    }

    return accounts
  } catch (error) {
    logger.error('Failed to get all GLM accounts:', error)
    return []
  }
}

// 更新账户
async function updateAccount(accountId, updates) {
  try {
    const account = await getAccount(accountId)
    if (!account) {
      throw new Error('Account not found')
    }

    const client = redisClient.getClientSafe()

    // 准备更新数据
    const updateData = {}

    if (updates.name !== undefined) updateData.name = updates.name
    if (updates.description !== undefined) updateData.description = updates.description
    if (updates.apiKey !== undefined) updateData.apiKey = encrypt(updates.apiKey)
    if (updates.proxy !== undefined) {
      updateData.proxy = updates.proxy ? JSON.stringify(updates.proxy) : ''
    }
    if (updates.isActive !== undefined) updateData.isActive = String(updates.isActive)
    if (updates.accountType !== undefined) updateData.accountType = updates.accountType
    if (updates.priority !== undefined) updateData.priority = String(updates.priority)
    if (updates.schedulable !== undefined) updateData.schedulable = String(updates.schedulable)
    if (updates.supportedModels !== undefined) {
      updateData.supportedModels = JSON.stringify(updates.supportedModels)
    }
    if (updates.status !== undefined) updateData.status = updates.status
    if (updates.errorMessage !== undefined) updateData.errorMessage = updates.errorMessage

    // 更新 Redis
    await client.hSet(GLM_ACCOUNT_KEY_PREFIX + accountId, updateData)

    // 更新共享账户列表
    if (updates.accountType !== undefined) {
      if (updates.accountType === 'shared') {
        await client.sAdd(SHARED_GLM_ACCOUNTS_KEY, accountId)
      } else {
        await client.sRem(SHARED_GLM_ACCOUNTS_KEY, accountId)
      }
    }

    logger.info(`✅ Updated GLM account: ${accountId}`)

    return await getAccount(accountId)
  } catch (error) {
    logger.error(`Failed to update GLM account ${accountId}:`, error)
    throw error
  }
}

// 删除账户
async function deleteAccount(accountId) {
  try {
    const client = redisClient.getClientSafe()

    // 从共享列表中移除
    await client.sRem(SHARED_GLM_ACCOUNTS_KEY, accountId)

    // 删除账户数据
    await client.del(GLM_ACCOUNT_KEY_PREFIX + accountId)

    logger.info(`🗑️  Deleted GLM account: ${accountId}`)

    return { success: true }
  } catch (error) {
    logger.error(`Failed to delete GLM account ${accountId}:`, error)
    throw error
  }
}

// 获取共享账户列表
async function getSharedAccounts() {
  try {
    const client = redisClient.getClientSafe()
    const accountIds = await client.sMembers(SHARED_GLM_ACCOUNTS_KEY)

    const accounts = []
    for (const accountId of accountIds) {
      const account = await getAccount(accountId)
      if (account && account.isActive === 'true' && account.status !== 'error') {
        accounts.push(account)
      }
    }

    return accounts
  } catch (error) {
    logger.error('Failed to get shared GLM accounts:', error)
    return []
  }
}

// 标记账户已使用
async function markAccountUsed(accountId) {
  try {
    const client = redisClient.getClientSafe()
    await client.hSet(GLM_ACCOUNT_KEY_PREFIX + accountId, {
      lastUsedAt: new Date().toISOString()
    })
  } catch (error) {
    logger.error(`Failed to mark GLM account ${accountId} as used:`, error)
  }
}

// 测试账户连接
async function testAccount(accountId) {
  try {
    const account = await getAccount(accountId)
    if (!account) {
      throw new Error('Account not found')
    }

    const apiUrl = config.glm?.apiUrl || 'https://open.bigmodel.cn/api/paas/v4'
    const testUrl = `${apiUrl}/chat/completions`

    // 准备代理
    let proxyAgent = null
    if (account.proxy) {
      proxyAgent = ProxyHelper.createProxyAgent(account.proxy)
    }

    // 发送测试请求
    const response = await axios.post(
      testUrl,
      {
        model: 'glm-4.5',
        messages: [{ role: 'user', content: 'Hello' }],
        max_tokens: 10
      },
      {
        headers: {
          Authorization: `Bearer ${account.apiKey}`,
          'Content-Type': 'application/json'
        },
        httpsAgent: proxyAgent,
        httpAgent: proxyAgent,
        timeout: 10000
      }
    )

    if (response.status === 200) {
      await updateAccount(accountId, {
        status: 'active',
        errorMessage: ''
      })
      return { success: true, message: 'Connection test successful' }
    } else {
      throw new Error(`Unexpected status code: ${response.status}`)
    }
  } catch (error) {
    const errorMessage = error.response?.data?.error?.message || error.message
    await updateAccount(accountId, {
      status: 'error',
      errorMessage
    })
    logger.error(`GLM account ${accountId} test failed:`, errorMessage)
    return { success: false, error: errorMessage }
  }
}

module.exports = {
  createAccount,
  getAccount,
  getAllAccounts,
  updateAccount,
  deleteAccount,
  getSharedAccounts,
  markAccountUsed,
  testAccount
}