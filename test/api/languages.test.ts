/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { describe, it, before } from 'node:test'
import assert from 'node:assert/strict'
import request from 'supertest'
import type { Express } from 'express'
import { createTestApp } from './helpers/setup'

let app: Express

before(async () => {
  const result = await createTestApp()
  app = result.app
}, { timeout: 60000 })

void describe('/rest/languages', () => {
  void it('GET all languages', async () => {
    const res = await request(app)
      .get('/rest/languages')

    assert.equal(res.status, 200)
    assert.ok(res.headers['content-type']?.includes('application/json'))
    assert.ok(Array.isArray(res.body))
    assert.ok(res.body.length > 0)
    assert.equal(res.body.some((lang: { key: string }) => lang.key === 'tlh_AA'), false)
    for (const lang of res.body) {
      assert.equal(typeof lang.key, 'string')
      assert.equal(typeof lang.lang, 'string')
      if (lang.icons !== undefined) assert.ok(Array.isArray(lang.icons))
      assert.equal(typeof lang.percentage, 'number')
      if (lang.shortKey !== undefined) assert.equal(typeof lang.shortKey, 'string')
      assert.equal(typeof lang.gauge, 'string')
    }
  })

  void it('GET /rest/languages rejects unapproved locale query parameters with 400', async () => {
    for (const query of ['locale=tlh_AA', 'locale=%74lh_AA', 'lang=TLH_AA', 'language=tlh_AA']) {
      const res = await request(app)
        .get(`/rest/languages?${query}`)
      assert.equal(res.status, 400)
      assert.deepEqual(res.body, { error: 'Unsupported or unapproved language code.' })
    }
  })

  void it('GET /rest/languages accepts approved locale query parameter', async () => {
    const res = await request(app)
      .get('/rest/languages?locale=en')
    assert.equal(res.status, 200)
    assert.ok(Array.isArray(res.body))
  })

  void it('GET localized endpoint falls back safely to en when language cookie is unapproved', async () => {
    const res = await request(app)
      .get('/rest/products/search?q=Apple')
      .set('Cookie', 'language=tlh_AA')
    assert.equal(res.status, 200)
    assert.equal(res.body.status, 'success')
  })
})
