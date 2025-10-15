#!/usr/bin/env node

/**
 * 快速重置管理员密码脚本
 */

const bcrypt = require('bcryptjs')
const redis = require('../src/models/redis')
const readline = require('readline')

const rl = readline.createInterface({
  input: process.stdin,
  output: process.stdout
})

async function resetPassword() {
  try {
    // 连接 Redis
    console.log('🔗 正在连接 Redis...')
    await redis.connect()
    console.log('✅ Redis 连接成功\n')

    // 获取当前管理员信息
    const adminCreds = await redis.client.hgetall('session:admin_credentials')

    if (!adminCreds || !adminCreds.username) {
      console.error('❌ 未找到管理员账户！')
      process.exit(1)
    }

    console.log('📋 当前管理员信息:')
    console.log(`   用户名: ${adminCreds.username}`)
    console.log(`   创建时间: ${adminCreds.createdAt}\n`)

    // 提示输入新密码
    rl.question('🔑 请输入新密码（至少 8 位）: ', async (newPassword) => {
      if (!newPassword || newPassword.length < 8) {
        console.error('\n❌ 密码长度至少为 8 位！')
        rl.close()
        await redis.disconnect()
        process.exit(1)
      }

      // 哈希新密码
      console.log('\n🔐 正在加密密码...')
      const passwordHash = await bcrypt.hash(newPassword, 10)

      // 更新 Redis
      await redis.client.hset('session:admin_credentials', {
        username: adminCreds.username,
        passwordHash: passwordHash,
        createdAt: adminCreds.createdAt,
        updatedAt: new Date().toISOString()
      })

      console.log('\n✅ 密码重置成功！')
      console.log('\n📋 新的登录信息:')
      console.log(`   用户名: ${adminCreds.username}`)
      console.log(`   密码: ${newPassword}`)
      console.log('\n🌐 请访问: http://localhost:3000/admin-next/api-stats')

      rl.close()
      await redis.disconnect()
      process.exit(0)
    })
  } catch (error) {
    console.error('❌ 重置密码失败:', error)
    await redis.disconnect()
    process.exit(1)
  }
}

resetPassword()