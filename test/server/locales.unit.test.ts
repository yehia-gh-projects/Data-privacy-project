/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { describe, it, beforeEach, mock } from 'node:test'
import assert from 'node:assert/strict'
import config from 'config'
import {
  DEFAULT_LOCALE,
  enforceI18nAssetAllowlist,
  enforceLocaleCookieAllowlist,
  getAllowedLocales,
  isAllowedLocale,
  resolveSafeLocale
} from '../../lib/locales'

void describe('locales allowlist', () => {
  beforeEach(() => {
    mock.restoreAll()
  })

  void it('excludes tlh_AA by default and includes official locales', () => {
    const allowed = getAllowedLocales()
    assert.equal(allowed.has('en'), true)
    assert.equal(allowed.has('de_DE'), true)
    assert.equal(allowed.has('tlh_AA'), false)
    assert.equal(isAllowedLocale('tlh_AA'), false)
    assert.equal(resolveSafeLocale('tlh_AA'), DEFAULT_LOCALE)
  })

  void it('includes tlh_AA only when enableExtraLanguages config flag is true', () => {
    mock.method(config, 'has', (key: string) => key === 'application.enableExtraLanguages')
    mock.method(config, 'get', (key: string) => key === 'application.enableExtraLanguages')

    assert.equal(isAllowedLocale('tlh_AA'), true)
    assert.equal(resolveSafeLocale('tlh_AA'), 'tlh_AA')
  })

  void it('enforceI18nAssetAllowlist allows official locale files and blocks tlh_AA, case variants, encoded paths, and traversal', () => {
    const middleware = enforceI18nAssetAllowlist()

    for (const validPath of ['/assets/i18n/en.json', '/assets/i18n/de_DE.json', '/assets/i18n/zh_TW.json', '/assets/public/images/products/apple_juice.jpg']) {
      const req: any = { baseUrl: '', path: validPath }
      const res: any = { status: mock.fn(() => res), json: mock.fn() }
      const next = mock.fn()
      middleware(req, res, next)
      assert.equal(next.mock.calls.length, 1)
      assert.equal(res.status.mock.calls.length, 0)
    }

    for (const blockedPath of [
      '/assets/i18n/tlh_AA.json',
      '/assets/i18n/TLH_AA.json',
      '/assets/i18n/EN.json',
      '/assets/i18n/%74lh_AA.json',
      '/assets/i18n/%2574lh_AA.json',
      '/%61ssets/i18n/tlh_AA.json',
      '/assets/./i18n/tlh_AA.json',
      '/assets/foo/../i18n/tlh_AA.json',
      '/ASSETS/I18N/tlh_AA.json',
      '/assets/i18n/unknown.json',
      '/assets/i18n/../en.json',
      '/assets/i18n/'
    ]) {
      const req: any = { baseUrl: '', path: blockedPath }
      const res: any = { status: mock.fn(() => res), json: mock.fn() }
      const next = mock.fn()
      middleware(req, res, next)
      assert.equal(next.mock.calls.length, 0)
      assert.equal(res.status.mock.calls[0].arguments[0], 400)
      assert.deepEqual(res.json.mock.calls[0].arguments[0], { error: 'Unsupported or unapproved language code.' })
    }
  })

  void it('enforceLocaleCookieAllowlist falls back unapproved language cookies to en', () => {
    const middleware = enforceLocaleCookieAllowlist()

    const validReq: any = { cookies: { language: 'fr_FR' } }
    const next1 = mock.fn()
    middleware(validReq, {} as any, next1)
    assert.equal(validReq.cookies.language, 'fr_FR')
    assert.equal(next1.mock.calls.length, 1)

    const invalidReq: any = { cookies: { language: 'tlh_AA' } }
    const next2 = mock.fn()
    middleware(invalidReq, {} as any, next2)
    assert.equal(invalidReq.cookies.language, 'en')
    assert.equal(next2.mock.calls.length, 1)
  })
})
