/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import path from 'node:path'
import config from 'config'
import { type NextFunction, type Request, type Response } from 'express'
import locales from '../data/static/locales.json'

export const DEFAULT_LOCALE = 'en'
export const EXTRA_LOCALES = new Set(['tlh_AA'])

const OFFICIAL_LOCALE_KEYS = new Set(locales.map((locale: { key: string }) => locale.key))
const I18N_PREFIX_REGEX = /^\/assets\/i18n(?:\/|$)/i
const I18N_ASSET_EXACT_REGEX = /^\/assets\/i18n\/([A-Za-z0-9_]+)\.json$/

export function isExtraLanguagesEnabled (): boolean {
  return config.has('application.enableExtraLanguages') && config.get<boolean>('application.enableExtraLanguages') === true
}

export function getAllowedLocales (): Set<string> {
  const allowed = new Set(OFFICIAL_LOCALE_KEYS)
  if (isExtraLanguagesEnabled()) {
    for (const extra of EXTRA_LOCALES) {
      allowed.add(extra)
    }
  }
  return allowed
}

export function isAllowedLocale (locale: unknown): locale is string {
  return typeof locale === 'string' && getAllowedLocales().has(locale)
}

export function resolveSafeLocale (locale: unknown): string {
  return isAllowedLocale(locale) ? locale : DEFAULT_LOCALE
}

export function enforceI18nAssetAllowlist () {
  return (req: Request, res: Response, next: NextFunction) => {
    const rawPath = `${req.baseUrl ?? ''}${req.path ?? ''}`
    let decodedPath: string
    try {
      decodedPath = decodeURIComponent(rawPath)
    } catch {
      if (rawPath.toLowerCase().includes('i18n')) {
        return res.status(400).json({ error: 'Unsupported or unapproved language code.' })
      }
      next()
      return
    }

    const normalizedPath = path.posix.normalize(decodedPath.replace(/\\/g, '/'))
    if (!I18N_PREFIX_REGEX.test(decodedPath) && !I18N_PREFIX_REGEX.test(normalizedPath)) {
      next()
      return
    }

    const match = I18N_ASSET_EXACT_REGEX.exec(normalizedPath)
    if (!match || !isAllowedLocale(match[1])) {
      return res.status(400).json({ error: 'Unsupported or unapproved language code.' })
    }

    next()
  }
}

export function enforceLocaleCookieAllowlist () {
  return (req: Request, _res: Response, next: NextFunction) => {
    if (req.cookies?.language !== undefined && !isAllowedLocale(req.cookies.language)) {
      req.cookies.language = DEFAULT_LOCALE
    }
    next()
  }
}
