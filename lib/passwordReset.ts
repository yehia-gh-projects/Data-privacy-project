/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import crypto from 'node:crypto'
import config from 'config'
import * as security from './insecurity'

export interface PasswordResetPolicy {
  minSecurityAnswerLength: number
  minPasswordLength: number
  maxFailedAttempts: number
  lockoutWindowMs: number
}

const DEFAULT_POLICY: PasswordResetPolicy = {
  minSecurityAnswerLength: 12,
  minPasswordLength: 8,
  maxFailedAttempts: 5,
  lockoutWindowMs: 15 * 60 * 1000
}

// SHA-256 digests (trimmed lowercase) of known OSINT-exposed / weak seeded answers
const COMPROMISED_ANSWER_SHA256 = new Set([
  '90cc33a41b541af2c1964e3e10a46088cbdedf63031efaa35d588a698c91193f', // jim
  'dedd4d78dedef1632fec72a35c861164e4e5c74a01c36da52bed99873409c022', // bender
  '8fe6aee50b994e71b1e14e31de021753ea1a2818718e76131a3b80136c9bf0f4', // bjoern
  '240d613279d2b0580df792a79b1acff298850681de72369f7dfa619e52965be9', // morty
  '555b9976e8af37884f1f536dd46ae8a71a1318c54ffe65fba6ec5b92ae78ffe5', // bjoern@owasp.org
  'b8d7a28ff917923395fd3bc957bd6595747a9190271994db924d2af5b7ec8d27', // uvogin
  'f7749cc538ab23fe98a28ff7f072db0a59688e2f33a59fa0784cdae7f6197836', // support
  '3cf7a1c47d826c381e56ce1fae7bcf5689ea00b3d4febe9a9f9cbb6ad87f10aa', // stan
  'c7b16796a97e22f846e93b2337de52b29a223a0256484334c2f2441795ca4782', // evm
  'fc40f60f32bbfbe98b1b9c7b780a31b02d20564b891be97c0078c5ca6805b2de', // basil
  '4c1b81a84e06216707174fe6e5618b611dcc27ffdbc02e05f093163af4812d8b', // test
  '221f5bcaa2fa73956210a4a836d9e9bf496db62ea1ea79e518a9af38114db51e', // chris.pike
  'd1e611f425a1e4133cdb35d6e34954cf4037cf7f5ceda0d77bcab79ca05e4ca7', // rapper
  '68c1aeb246379719ba14ee1ee1559590ec123a2536620c1a52dcd9eabc3b9b4a', // amy
  '7001d021ceb43b307f9f892dc201d356645ba2300135a0c7865a17cccd38d160' // geoStalkingMeta
])

const DUMMY_SALT = '00112233445566778899aabbccddeeff'
const SCRYPT_PREFIX = 'scrypt$'

interface AttemptRecord {
  count: number
  windowStart: number
}

const failedAttemptStore = new Map<string, AttemptRecord>()

export function getPasswordResetPolicy (): PasswordResetPolicy {
  if (config.has('application.passwordResetPolicy')) {
    const configured = config.get<Partial<PasswordResetPolicy>>('application.passwordResetPolicy')
    return {
      minSecurityAnswerLength: configured.minSecurityAnswerLength ?? DEFAULT_POLICY.minSecurityAnswerLength,
      minPasswordLength: configured.minPasswordLength ?? DEFAULT_POLICY.minPasswordLength,
      maxFailedAttempts: configured.maxFailedAttempts ?? DEFAULT_POLICY.maxFailedAttempts,
      lockoutWindowMs: configured.lockoutWindowMs ?? DEFAULT_POLICY.lockoutWindowMs
    }
  }
  return DEFAULT_POLICY
}

export function hashSecurityAnswer (answer: string): string {
  const salt = crypto.randomBytes(16).toString('hex')
  const derived = crypto.scryptSync(answer, salt, 32).toString('hex')
  return `${SCRYPT_PREFIX}${salt}$${derived}`
}

export function verifySecurityAnswerHash (candidateAnswer: string, storedHash?: string | null): boolean {
  if (!storedHash) {
    // Perform dummy scrypt work to avoid timing differences when a user has no stored answer
    crypto.scryptSync(candidateAnswer, DUMMY_SALT, 32)
    return false
  }

  if (storedHash.startsWith(SCRYPT_PREFIX)) {
    const parts = storedHash.split('$')
    if (parts.length !== 3 || !parts[1] || !parts[2]) {
      return false
    }
    const candidateBuf = crypto.scryptSync(candidateAnswer, parts[1], 32)
    const storedBuf = Buffer.from(parts[2], 'hex')
    if (candidateBuf.length !== storedBuf.length) {
      return false
    }
    return crypto.timingSafeEqual(candidateBuf, storedBuf)
  }

  const candidateHmac = Buffer.from(security.hmac(candidateAnswer), 'hex')
  const storedBuf = Buffer.from(storedHash, 'hex')
  if (candidateHmac.length !== storedBuf.length) {
    return false
  }
  return crypto.timingSafeEqual(candidateHmac, storedBuf)
}

function countCharacterClasses (value: string): number {
  let classes = 0
  if (/[a-z]/.test(value)) classes++
  if (/[A-Z]/.test(value)) classes++
  if (/[0-9]/.test(value)) classes++
  if (/[^a-zA-Z0-9]/.test(value)) classes++
  return classes
}

export function isCompromisedSecurityAnswer (answer: string): boolean {
  const normalizedDigest = crypto.createHash('sha256').update(answer.trim().toLowerCase()).digest('hex')
  return COMPROMISED_ANSWER_SHA256.has(normalizedDigest)
}

export function isStrongSecurityAnswer (answer: string): boolean {
  const trimmed = answer.trim()
  const { minSecurityAnswerLength } = getPasswordResetPolicy()
  if (trimmed.length < minSecurityAnswerLength) {
    return false
  }
  if (countCharacterClasses(trimmed) < 2) {
    return false
  }
  if (isCompromisedSecurityAnswer(trimmed)) {
    return false
  }
  return true
}

export function validateNewPassword (newPassword: string, email: string): string | null {
  const { minPasswordLength } = getPasswordResetPolicy()
  if (newPassword.trim().length === 0 || newPassword.length < minPasswordLength) {
    return `New password must be at least ${minPasswordLength} characters long.`
  }
  if (countCharacterClasses(newPassword) < 2 && newPassword.length < 12) {
    return 'New password does not meet complexity requirements.'
  }
  const normalizedEmail = email.trim().toLowerCase()
  const localPart = normalizedEmail.split('@')[0]
  const normalizedPassword = newPassword.trim().toLowerCase()
  if (normalizedPassword === normalizedEmail || (localPart && normalizedPassword === localPart)) {
    return 'New password must not match your email address.'
  }
  return null
}

function getRateLimitKeys (email: string, ip?: string): string[] {
  const keys = [`email:${email.trim().toLowerCase()}`]
  if (ip) {
    keys.push(`ip:${ip}`)
  }
  return keys
}

export function isResetRateLimited (email: string, ip?: string, now = Date.now()): boolean {
  const { maxFailedAttempts, lockoutWindowMs } = getPasswordResetPolicy()
  for (const key of getRateLimitKeys(email, ip)) {
    const entry = failedAttemptStore.get(key)
    if (!entry) {
      continue
    }
    if (now - entry.windowStart > lockoutWindowMs) {
      failedAttemptStore.delete(key)
      continue
    }
    if (entry.count >= maxFailedAttempts) {
      return true
    }
  }
  return false
}

export function recordFailedResetAttempt (email: string, ip?: string, now = Date.now()): void {
  const { lockoutWindowMs } = getPasswordResetPolicy()
  for (const key of getRateLimitKeys(email, ip)) {
    const entry = failedAttemptStore.get(key)
    if (!entry || now - entry.windowStart > lockoutWindowMs) {
      failedAttemptStore.set(key, { count: 1, windowStart: now })
    } else {
      entry.count += 1
    }
  }
}

export function clearResetAttempts (email: string, ip?: string): void {
  for (const key of getRateLimitKeys(email, ip)) {
    failedAttemptStore.delete(key)
  }
}

export function resetAttemptStore (): void {
  failedAttemptStore.clear()
}

export function selectDecoyQuestion<T> (email: string, questions: T[]): T | undefined {
  if (questions.length === 0) {
    return undefined
  }
  const digest = crypto.createHash('sha256').update(`decoy:${email.trim().toLowerCase()}`).digest()
  const index = digest.readUInt32BE(0) % questions.length
  return questions[index]
}

export function invalidateUserSessions (userId: number): void {
  for (const [token, session] of Object.entries(security.authenticatedUsers.tokenMap)) {
    if (session?.data?.id === userId) {
      delete security.authenticatedUsers.tokenMap[token]
    }
  }
  delete security.authenticatedUsers.idMap[userId]
}
