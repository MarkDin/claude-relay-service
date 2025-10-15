const glmAccountService = require('./glmAccountService')
const accountGroupService = require('./accountGroupService')
const redis = require('../models/redis')
const logger = require('../utils/logger')

class UnifiedGLMScheduler {
  constructor() {
    this.SESSION_MAPPING_PREFIX = 'unified_glm_session_mapping:'
  }

  // 🔧 辅助方法：检查账户是否可调度
  _isSchedulable(schedulable) {
    if (schedulable === undefined || schedulable === null) {
      return true
    }
    return schedulable !== false && schedulable !== 'false'
  }

  // 🎯 统一调度 GLM 账号
  async selectAccountForApiKey(apiKeyData, sessionHash = null, requestedModel = null) {
    try {
      // 如果 API Key 绑定了专属账户或分组，优先使用
      if (apiKeyData.glmAccountId) {
        // 检查是否是分组
        if (apiKeyData.glmAccountId.startsWith('group:')) {
          const groupId = apiKeyData.glmAccountId.replace('group:', '')
          logger.info(
            `🎯 API key ${apiKeyData.name} is bound to group ${groupId}, selecting from group`
          )
          return await this.selectAccountFromGroup(groupId, sessionHash, requestedModel, apiKeyData)
        }

        // 普通专属账户
        const boundAccount = await glmAccountService.getAccount(apiKeyData.glmAccountId)
        if (boundAccount && boundAccount.isActive === 'true' && boundAccount.status !== 'error') {
          logger.info(
            `🎯 Using bound dedicated GLM account: ${boundAccount.name} (${apiKeyData.glmAccountId}) for API key ${apiKeyData.name}`
          )
          await glmAccountService.markAccountUsed(apiKeyData.glmAccountId)
          return {
            accountId: apiKeyData.glmAccountId,
            accountType: 'glm'
          }
        } else {
          logger.warn(
            `⚠️ Bound GLM account ${apiKeyData.glmAccountId} is not available, falling back to pool`
          )
        }
      }

      // 如果有会话哈希，检查是否有已映射的账户
      if (sessionHash) {
        const mappedAccount = await this._getSessionMapping(sessionHash)
        if (mappedAccount) {
          const isAvailable = await this._isAccountAvailable(
            mappedAccount.accountId,
            mappedAccount.accountType
          )
          if (isAvailable) {
            await this._extendSessionMappingTTL(sessionHash)
            logger.info(
              `🎯 Using sticky session account: ${mappedAccount.accountId} (${mappedAccount.accountType}) for session ${sessionHash}`
            )
            await glmAccountService.markAccountUsed(mappedAccount.accountId)
            return mappedAccount
          } else {
            logger.warn(
              `⚠️ Mapped account ${mappedAccount.accountId} is no longer available, selecting new account`
            )
            await this._deleteSessionMapping(sessionHash)
          }
        }
      }

      // 获取所有可用账户
      const availableAccounts = await this._getAllAvailableAccounts(apiKeyData, requestedModel)

      if (availableAccounts.length === 0) {
        if (requestedModel) {
          throw new Error(
            `No available GLM accounts support the requested model: ${requestedModel}`
          )
        } else {
          throw new Error('No available GLM accounts')
        }
      }

      // 按优先级和最后使用时间排序
      const sortedAccounts = this._sortAccountsByPriority(availableAccounts)

      // 选择第一个账户
      const selectedAccount = sortedAccounts[0]

      logger.info(
        `✅ Selected GLM account: ${selectedAccount.name} (${selectedAccount.id}), priority: ${selectedAccount.priority}`
      )

      // 更新账户使用时间
      await glmAccountService.markAccountUsed(selectedAccount.id)

      // 如果有会话哈希，创建会话映射
      if (sessionHash) {
        await this._setSessionMapping(sessionHash, selectedAccount.id, 'glm')
      }

      return {
        accountId: selectedAccount.id,
        accountType: 'glm'
      }
    } catch (error) {
      logger.error('GLM account selection failed:', error)
      throw error
    }
  }

  // 从分组中选择账户
  async selectAccountFromGroup(groupId, sessionHash, requestedModel, apiKeyData) {
    try {
      const group = await accountGroupService.getGroup(groupId)
      if (!group || !group.accounts || group.accounts.length === 0) {
        throw new Error(`Group ${groupId} not found or has no accounts`)
      }

      // 过滤出 GLM 类型的账户
      const glmAccountIds = group.accounts.filter((acc) => acc.platform === 'glm').map((acc) => acc.accountId)

      if (glmAccountIds.length === 0) {
        throw new Error(`No GLM accounts found in group ${groupId}`)
      }

      // 获取所有账户详情
      const accounts = []
      for (const accountId of glmAccountIds) {
        const account = await glmAccountService.getAccount(accountId)
        if (
          account &&
          account.isActive === 'true' &&
          account.status !== 'error' &&
          this._isSchedulable(account.schedulable)
        ) {
          // 检查模型支持
          if (requestedModel && account.supportedModels && account.supportedModels.length > 0) {
            if (!account.supportedModels.includes(requestedModel)) {
              continue
            }
          }
          accounts.push(account)
        }
      }

      if (accounts.length === 0) {
        throw new Error(`No available GLM accounts in group ${groupId}`)
      }

      // 按优先级排序
      const sortedAccounts = this._sortAccountsByPriority(accounts)
      const selectedAccount = sortedAccounts[0]

      logger.info(
        `✅ Selected GLM account from group ${groupId}: ${selectedAccount.name} (${selectedAccount.id})`
      )

      await glmAccountService.markAccountUsed(selectedAccount.id)

      if (sessionHash) {
        await this._setSessionMapping(sessionHash, selectedAccount.id, 'glm')
      }

      return {
        accountId: selectedAccount.id,
        accountType: 'glm'
      }
    } catch (error) {
      logger.error(`Failed to select GLM account from group ${groupId}:`, error)
      throw error
    }
  }

  // 获取所有可用账户
  async _getAllAvailableAccounts(apiKeyData, requestedModel) {
    const accounts = await glmAccountService.getSharedAccounts()

    return accounts.filter((account) => {
      // 检查可调度性
      if (!this._isSchedulable(account.schedulable)) {
        return false
      }

      // 检查模型支持
      if (requestedModel && account.supportedModels && account.supportedModels.length > 0) {
        if (!account.supportedModels.includes(requestedModel)) {
          return false
        }
      }

      return true
    })
  }

  // 按优先级排序账户
  _sortAccountsByPriority(accounts) {
    return accounts.sort((a, b) => {
      const priorityA = parseInt(a.priority) || 50
      const priorityB = parseInt(b.priority) || 50

      if (priorityA !== priorityB) {
        return priorityA - priorityB
      }

      // 优先级相同时，选择最近最少使用的
      const lastUsedA = a.lastUsedAt ? new Date(a.lastUsedAt).getTime() : 0
      const lastUsedB = b.lastUsedAt ? new Date(b.lastUsedAt).getTime() : 0

      return lastUsedA - lastUsedB
    })
  }

  // 检查账户是否可用
  async _isAccountAvailable(accountId, accountType) {
    if (accountType !== 'glm') {
      return false
    }

    const account = await glmAccountService.getAccount(accountId)
    return account && account.isActive === 'true' && account.status !== 'error'
  }

  // 获取会话映射
  async _getSessionMapping(sessionHash) {
    try {
      const client = redis.getClientSafe()
      const key = this.SESSION_MAPPING_PREFIX + sessionHash
      const data = await client.get(key)

      if (!data) {
        return null
      }

      return JSON.parse(data)
    } catch (error) {
      logger.error('Failed to get GLM session mapping:', error)
      return null
    }
  }

  // 设置会话映射
  async _setSessionMapping(sessionHash, accountId, accountType) {
    try {
      const client = redis.getClientSafe()
      const key = this.SESSION_MAPPING_PREFIX + sessionHash
      const data = JSON.stringify({ accountId, accountType })

      // 设置 TTL 为 24 小时
      await client.set(key, data, { EX: 24 * 60 * 60 })

      logger.debug(`Set GLM session mapping: ${sessionHash} -> ${accountId}`)
    } catch (error) {
      logger.error('Failed to set GLM session mapping:', error)
    }
  }

  // 删除会话映射
  async _deleteSessionMapping(sessionHash) {
    try {
      const client = redis.getClientSafe()
      const key = this.SESSION_MAPPING_PREFIX + sessionHash
      await client.del(key)
    } catch (error) {
      logger.error('Failed to delete GLM session mapping:', error)
    }
  }

  // 延长会话映射 TTL
  async _extendSessionMappingTTL(sessionHash) {
    try {
      const client = redis.getClientSafe()
      const key = this.SESSION_MAPPING_PREFIX + sessionHash
      await client.expire(key, 24 * 60 * 60)
    } catch (error) {
      logger.error('Failed to extend GLM session mapping TTL:', error)
    }
  }
}

module.exports = new UnifiedGLMScheduler()