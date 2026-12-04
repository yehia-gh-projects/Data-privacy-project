/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { describe, it, before, beforeEach } from 'node:test'
import assert from 'node:assert/strict'
import request from 'supertest'
import type { Express } from 'express'
import config from 'config'
import { createTestApp } from './helpers/setup'
import { login } from './helpers/auth'
import { resetAttemptStore } from '../../lib/passwordReset'

let app: Express

before(async () => {
  const result = await createTestApp()
  app = result.app
}, { timeout: 60000 })

void describe('/rest/user/change-password', () => {
  void it('GET password change for newly created user with recognized token as Authorization header', async () => {
    await request(app)
      .post('/api/Users')
      .set({ 'content-type': 'application/json' })
      .send({
        email: 'kuni@be.rt',
        password: 'kunigunde'
      })
      .expect(201)

    const { token } = await login(app, { email: 'kuni@be.rt', password: 'kunigunde' })

    const res = await request(app)
      .get('/rest/user/change-password?current=kunigunde&new=foo&repeat=foo')
      .set({ Authorization: 'Bearer ' + token })

    assert.equal(res.status, 200)
  })

  void it('GET password change with passing wrong current password', async () => {
    const { token } = await login(app, {
      email: 'bjoern@' + config.get<string>('application.domain'),
      password: 'monkey summer birthday are all bad passwords but work just fine in a long passphrase'
    })

    const res = await request(app)
      .get('/rest/user/change-password?current=definetely_wrong&new=blubb&repeat=blubb')
      .set({ Authorization: 'Bearer ' + token })

    assert.equal(res.status, 401)
    assert.ok(res.text.includes('Current password is not correct'))
  })

  void it('GET password change without passing any passwords', async () => {
    const res = await request(app)
      .get('/rest/user/change-password')

    assert.equal(res.status, 401)
    assert.ok(res.text.includes('Password cannot be empty'))
  })

  void it('GET password change with passing wrong repeated password', async () => {
    const res = await request(app)
      .get('/rest/user/change-password?new=foo&repeat=bar')

    assert.equal(res.status, 401)
    assert.ok(res.text.includes('New and repeated password do not match'))
  })

  void it('GET password change without passing an authorization token', async () => {
    const res = await request(app)
      .get('/rest/user/change-password?new=foo&repeat=foo')

    assert.equal(res.status, 500)
    assert.ok(res.headers['content-type']?.includes('text/html'))
    assert.ok(res.text.includes('<h1>' + config.get<string>('application.name') + ' (Express'))
    assert.ok(res.text.includes('Error: Blocked illegal activity'))
  })

  void it('GET password change with passing unrecognized authorization token', async () => {
    const res = await request(app)
      .get('/rest/user/change-password?new=foo&repeat=foo')
      .set({ Authorization: 'Bearer unknown' })

    assert.equal(res.status, 500)
    assert.ok(res.headers['content-type']?.includes('text/html'))
    assert.ok(res.text.includes('<h1>' + config.get<string>('application.name') + ' (Express'))
    assert.ok(res.text.includes('Error: Blocked illegal activity'))
  })

  void it('GET password change for Bender without current password using GET request', async () => {
    const { token } = await login(app, {
      email: 'bender@' + config.get<string>('application.domain'),
      password: 'OhG0dPlease1nsertLiquor!'
    })

    const res = await request(app)
      .get('/rest/user/change-password?new=slurmCl4ssic&repeat=slurmCl4ssic')
      .set({ Authorization: 'Bearer ' + token })

    assert.equal(res.status, 200)
  })
})

void describe('/rest/user/reset-password', () => {
  beforeEach(() => {
    resetAttemptStore()
  })

  void it('POST password reset blocks OSINT-compromised answer for Uvogin (4★) and preserves account password', async () => {
    const domain = config.get<string>('application.domain')
    const res = await request(app)
      .post('/rest/user/reset-password')
      .set({ 'content-type': 'application/json' })
      .send({
        email: 'uvogin@' + domain,
        answer: 'Silence of the Lambs',
        new: 'HijackedPass#2026',
        repeat: 'HijackedPass#2026'
      })

    assert.equal(res.status, 401)
    assert.deepEqual(res.body, { error: 'Password reset verification failed.' })

    const loginRes = await request(app)
      .post('/rest/user/login')
      .set({ 'content-type': 'application/json' })
      .send({
        email: 'uvogin@' + domain,
        password: 'muda-muda > ora-ora'
      })
    assert.equal(loginRes.status, 200)
  })

  void it('POST password reset blocks weak seeded security answers (Bender, Jim, Bjoern, Morty)', async () => {
    const domain = config.get<string>('application.domain')
    const weakCases = [
      { email: 'bender@' + domain, answer: "Stop'n'Drop" },
      { email: 'jim@' + domain, answer: 'Samuel' },
      { email: 'bjoern@' + domain, answer: 'West-2082' },
      { email: 'bjoern@owasp.org', answer: 'Zaya' },
      { email: 'morty@' + domain, answer: '5N0wb41L' }
    ]

    for (const testCase of weakCases) {
      const res = await request(app)
        .post('/rest/user/reset-password')
        .set({ 'content-type': 'application/json' })
        .send({
          email: testCase.email,
          answer: testCase.answer,
          new: 'AttemptedPass#2026',
          repeat: 'AttemptedPass#2026'
        })
      assert.equal(res.status, 401)
      assert.deepEqual(res.body, { error: 'Password reset verification failed.' })
    }
  })

  void it('POST password reset succeeds for valid user with strong security answer, sanitizes response, and invalidates old session', async () => {
    const domain = config.get<string>('application.domain')
    const { token: priorToken } = await login(app, {
      email: 'ciso@' + domain,
      password: 'mDLx?94T~1CfVfZMzw@sJ9f?s3L6lbMqE70FfI8^54jbNikY5fymx7c!YbJb'
    })

    const res = await request(app)
      .post('/rest/user/reset-password')
      .set({ 'content-type': 'application/json' })
      .send({
        email: 'ciso@' + domain,
        answer: 'Brd?j8sEMziOvvBf§Be?jFZ77H?hgm',
        new: 'NewStrongCiso#2026',
        repeat: 'NewStrongCiso#2026'
      })

    assert.equal(res.status, 200)
    assert.equal(res.body.status, 'success')
    assert.equal(res.body.user.email, 'ciso@' + domain)
    assert.equal(res.body.user.password, undefined)
    assert.equal(res.body.user.totpSecret, undefined)

    const whoamiOld = await request(app)
      .get('/rest/user/whoami')
      .set({ Authorization: 'Bearer ' + priorToken })
    assert.deepEqual(whoamiOld.body, { user: {} })

    const { token: newToken } = await login(app, {
      email: 'ciso@' + domain,
      password: 'NewStrongCiso#2026'
    })
    assert.ok(newToken.length > 0)
  })

  void it('POST password reset enforces per-account lockout after 5 failed attempts even with X-Forwarded-For spoofing', async () => {
    const email = 'accountant@' + config.get<string>('application.domain')
    for (let i = 0; i < 5; i++) {
      const attempt = await request(app)
        .post('/rest/user/reset-password')
        .set({ 'content-type': 'application/json', 'X-Forwarded-For': `198.51.100.${i + 1}` })
        .send({
          email,
          answer: 'WrongGuess#123456',
          new: 'ValidNewPass#2026',
          repeat: 'ValidNewPass#2026'
        })
      assert.equal(attempt.status, 401)
    }

    const locked = await request(app)
      .post('/rest/user/reset-password')
      .set({ 'content-type': 'application/json', 'X-Forwarded-For': '203.0.113.250' })
      .send({
        email,
        answer: 'sdAffsdfrefrbgreq3423',
        new: 'ValidNewPass#2026',
        repeat: 'ValidNewPass#2026'
      })
    assert.equal(locked.status, 429)
    assert.deepEqual(locked.body, { error: 'Too many password reset attempts. Please try again later.' })
  })

  void it('POST password reset with wrong answer to security question returns generic 401', async () => {
    const res = await request(app)
      .post('/rest/user/reset-password')
      .set({ 'content-type': 'application/json' })
      .send({
        email: 'bjoern@' + config.get<string>('application.domain'),
        answer: 'WrongAnswer#2026',
        new: 'ValidNewPass#2026',
        repeat: 'ValidNewPass#2026'
      })

    assert.equal(res.status, 401)
    assert.deepEqual(res.body, { error: 'Password reset verification failed.' })
  })

  void it('POST password reset without any data returns 400', async () => {
    const res = await request(app)
      .post('/rest/user/reset-password')

    assert.equal(res.status, 400)
    assert.deepEqual(res.body, { error: 'Email and security answer are required.' })
  })

  void it('POST password reset without new password throws a 400 error', async () => {
    const res = await request(app)
      .post('/rest/user/reset-password')
      .set({ 'content-type': 'application/json' })
      .send({
        email: 'bjoern@' + config.get<string>('application.domain'),
        answer: 'SomeLongAnswer#2026',
        repeat: 'ValidNewPass#2026'
      })

    assert.equal(res.status, 400)
    assert.deepEqual(res.body, { error: 'Password cannot be empty.' })
  })

  void it('POST password reset with mismatching passwords throws a 400 error', async () => {
    const res = await request(app)
      .post('/rest/user/reset-password')
      .set({ 'content-type': 'application/json' })
      .send({
        email: 'bjoern@' + config.get<string>('application.domain'),
        answer: 'SomeLongAnswer#2026',
        new: 'ValidNewPass#2026',
        repeat: 'DifferentPass#2026'
      })

    assert.equal(res.status, 400)
    assert.deepEqual(res.body, { error: 'New and repeated password do not match.' })
  })

  void it('POST password reset rejects weak new passwords with 400', async () => {
    const res = await request(app)
      .post('/rest/user/reset-password')
      .set({ 'content-type': 'application/json' })
      .send({
        email: 'ciso@' + config.get<string>('application.domain'),
        answer: 'Brd?j8sEMziOvvBf§Be?jFZ77H?hgm',
        new: '12345',
        repeat: '12345'
      })

    assert.equal(res.status, 400)
    assert.match(res.body.error, /at least 8 characters/)
  })

  void it('POST password reset with no email address returns 400', async () => {
    const res = await request(app)
      .post('/rest/user/reset-password')
      .set({ 'content-type': 'application/json' })
      .send({
        answer: 'SomeLongAnswer#2026',
        new: 'ValidNewPass#2026',
        repeat: 'ValidNewPass#2026'
      })

    assert.equal(res.status, 400)
    assert.deepEqual(res.body, { error: 'Email and security answer are required.' })
  })

  void it('POST password reset with no answer to the security question returns 400', async () => {
    const res = await request(app)
      .post('/rest/user/reset-password')
      .set({ 'content-type': 'application/json' })
      .send({
        email: 'bjoern@' + config.get<string>('application.domain'),
        new: 'ValidNewPass#2026',
        repeat: 'ValidNewPass#2026'
      })

    assert.equal(res.status, 400)
    assert.deepEqual(res.body, { error: 'Email and security answer are required.' })
  })
})
