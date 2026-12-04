/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { describe, it, beforeEach } from 'node:test'
import assert from 'node:assert/strict'
import * as security from '../../lib/insecurity'
import { type UserModel } from '../../models/user'
import {
  clearResetAttempts,
  hashSecurityAnswer,
  invalidateUserSessions,
  isResetRateLimited,
  isStrongSecurityAnswer,
  recordFailedResetAttempt,
  resetAttemptStore,
  selectDecoyQuestion,
  validateNewPassword,
  verifySecurityAnswerHash
} from '../../lib/passwordReset'

void describe('passwordReset hardening', () => {
  beforeEach(() => {
    resetAttemptStore()
  })

  void it('hashes security answers with unique per-answer scrypt salts and verifies in constant time', () => {
    const answer = 'K9#vL2$mP5nQ8wR3xT7'
    const hashA = hashSecurityAnswer(answer)
    const hashB = hashSecurityAnswer(answer)

    assert.ok(hashA.startsWith('scrypt$'))
    assert.notEqual(hashA, hashB)
    assert.equal(verifySecurityAnswerHash(answer, hashA), true)
    assert.equal(verifySecurityAnswerHash('wrong-answer-1234', hashA), false)
    assert.equal(verifySecurityAnswerHash(answer, null), false)
    assert.equal(verifySecurityAnswerHash('admin123', security.hmac('admin123')), true)
  })

  void it('rejects weak, short, and OSINT-compromised security answers while accepting strong answers', () => {
    assert.equal(isStrongSecurityAnswer('Samuel'), false)
    assert.equal(isStrongSecurityAnswer("Stop'n'Drop"), false)
    assert.equal(isStrongSecurityAnswer('West-2082'), false)
    assert.equal(isStrongSecurityAnswer('5N0wb41L'), false)
    assert.equal(isStrongSecurityAnswer('Zaya'), false)
    assert.equal(isStrongSecurityAnswer('Silence of the Lambs'), false)
    assert.equal(isStrongSecurityAnswer('onlylowercaseletters'), false)
    assert.equal(isStrongSecurityAnswer('Brd?j8sEMziOvvBf§Be?jFZ77H?hgm'), true)
    assert.equal(isStrongSecurityAnswer('MyStrong-Answer#2026'), true)
  })

  void it('enforces new password complexity and rejects email-matching passwords', () => {
    assert.ok(validateNewPassword('short', 'user@juice-sh.op') != null)
    assert.ok(validateNewPassword('onlyletters', 'user@juice-sh.op') != null)
    assert.ok(validateNewPassword('user@juice-sh.op', 'user@juice-sh.op') != null)
    assert.equal(validateNewPassword('ValidPass#2026', 'user@juice-sh.op'), null)
  })

  void it('locks out account after repeated failed attempts regardless of IP changes', () => {
    const email = 'target@juice-sh.op'
    const baseTime = 1_700_000_000_000

    for (let i = 0; i < 5; i++) {
      assert.equal(isResetRateLimited(email, `10.0.0.${i}`, baseTime), false)
      recordFailedResetAttempt(email, `10.0.0.${i}`, baseTime)
    }

    // Even from a brand new spoofed IP, email lockout applies
    assert.equal(isResetRateLimited(email, '192.168.1.99', baseTime + 1000), true)

    clearResetAttempts(email, '192.168.1.99')
    assert.equal(isResetRateLimited(email, '192.168.1.99', baseTime + 1000), false)
  })

  void it('selects deterministic decoy questions for unknown emails', () => {
    const questions = [{ id: 1, question: 'Q1' }, { id: 2, question: 'Q2' }, { id: 3, question: 'Q3' }]
    const first = selectDecoyQuestion('unknown@example.com', questions)
    const second = selectDecoyQuestion('unknown@example.com', questions)
    assert.deepEqual(first, second)
    assert.ok(first != null)
  })

  void it('invalidates active user sessions upon password reset', () => {
    security.authenticatedUsers.put('tok-reset-1', { data: { id: 999 } as unknown as UserModel })
    assert.ok(security.authenticatedUsers.get('tok-reset-1') != null)

    invalidateUserSessions(999)
    assert.equal(security.authenticatedUsers.get('tok-reset-1'), undefined)
    assert.equal(security.authenticatedUsers.tokenOf({ id: 999 } as unknown as UserModel), undefined)
  })
})
