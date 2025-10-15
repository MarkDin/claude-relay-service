#!/usr/bin/env node

/**
 * GLM 功能测试脚本
 * 测试 GLM 账户管理、调度器和中继服务
 */

const glmAccountService = require('../src/services/glmAccountService')
const unifiedGLMScheduler = require('../src/services/unifiedGLMScheduler')
const redis = require('../src/models/redis')
const logger = require('../src/utils/logger')

async function testGLMFunctionality() {
  try {
    logger.info('=== 开始测试 GLM 功能 ===\n')

    // 1. 连接 Redis
    logger.info('1. 连接 Redis...')
    await redis.connect()
    logger.success('✅ Redis 连接成功\n')

    // 2. 测试账户创建
    logger.info('2. 测试创建 GLM 账户...')
    const testAccount = await glmAccountService.createAccount({
      name: 'Test GLM Account',
      apiKey: 'test_glm_api_key_12345',
      accountType: 'shared',
      priority: 50,
      schedulable: true,
      supportedModels: ['glm-4.5', 'glm-4.5-air']
    })
    logger.success(`✅ 创建账户成功: ${testAccount.id}\n`)

    // 3. 测试获取账户
    logger.info('3. 测试获取 GLM 账户...')
    const retrievedAccount = await glmAccountService.getAccount(testAccount.id)
    if (retrievedAccount) {
      logger.success('✅ 获取账户成功')
      logger.info(`   名称: ${retrievedAccount.name}`)
      logger.info(`   类型: ${retrievedAccount.accountType}`)
      logger.info(`   优先级: ${retrievedAccount.priority}`)
      logger.info(`   支持模型: ${retrievedAccount.supportedModels}\n`)
    }

    // 4. 测试获取所有共享账户
    logger.info('4. 测试获取所有共享账户...')
    const sharedAccounts = await glmAccountService.getSharedAccounts()
    logger.success(`✅ 找到 ${sharedAccounts.length} 个共享账户\n`)

    // 5. 测试调度器 - 模拟 API Key 数据
    logger.info('5. 测试 GLM 调度器...')
    const mockApiKeyData = {
      id: 'test_api_key',
      name: 'Test API Key',
      permissions: 'all'
    }

    try {
      const schedulerResult = await unifiedGLMScheduler.selectAccountForApiKey(
        mockApiKeyData,
        'test_session_hash',
        'glm-4.5'
      )
      logger.success('✅ 调度器选择账户成功')
      logger.info(`   选中账户: ${schedulerResult.accountId}`)
      logger.info(`   账户类型: ${schedulerResult.accountType}\n`)
    } catch (error) {
      logger.warn(`⚠️  调度器测试失败: ${error.message}\n`)
    }

    // 6. 测试更新账户
    logger.info('6. 测试更新 GLM 账户...')
    await glmAccountService.updateAccount(testAccount.id, {
      priority: 60,
      schedulable: false
    })
    const updatedAccount = await glmAccountService.getAccount(testAccount.id)
    logger.success('✅ 更新账户成功')
    logger.info(`   新优先级: ${updatedAccount.priority}`)
    logger.info(`   可调度: ${updatedAccount.schedulable}\n`)

    // 7. 测试删除账户
    logger.info('7. 测试删除 GLM 账户...')
    await glmAccountService.deleteAccount(testAccount.id)
    const deletedAccount = await glmAccountService.getAccount(testAccount.id)
    if (!deletedAccount) {
      logger.success('✅ 删除账户成功\n')
    } else {
      logger.error('❌ 删除账户失败\n')
    }

    // 8. 测试价格计算
    logger.info('8. 测试 GLM 模型价格计算...')
    const pricingService = require('../src/services/pricingService')
    const glmModels = ['glm-4.5', 'glm-4.5-air', 'glm-4-flash', 'glm-4-long']

    for (const model of glmModels) {
      const pricing = pricingService.getModelPricing(model)
      if (pricing) {
        logger.success(`✅ ${model}:`)
        logger.info(`   输入: ${pricing.input_cost_per_token} USD/token`)
        logger.info(`   输出: ${pricing.output_cost_per_token} USD/token`)
      }
    }
    console.log()

    // 9. 测试使用量计算
    logger.info('9. 测试使用量费用计算...')
    const mockUsage = {
      input_tokens: 1000,
      output_tokens: 500
    }
    const cost = pricingService.calculateCost(mockUsage, 'glm-4.5')
    logger.success('✅ 计算费用成功')
    logger.info(`   输入费用: ${pricingService.formatCost(cost.inputCost)}`)
    logger.info(`   输出费用: ${pricingService.formatCost(cost.outputCost)}`)
    logger.info(`   总费用: ${pricingService.formatCost(cost.totalCost)}\n`)

    logger.success('=== 所有测试完成 ===\n')
  } catch (error) {
    logger.error('❌ 测试过程中出错:', error)
  } finally {
    // 断开 Redis 连接
    await redis.disconnect()
    logger.info('👋 Redis 已断开连接')
  }
}

// 运行测试
testGLMFunctionality()