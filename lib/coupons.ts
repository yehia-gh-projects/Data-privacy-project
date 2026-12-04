/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import config from 'config'
import { CouponRedemptionModel } from '../models/couponRedemption'

export interface CampaignDefinition {
  code: string
  validFrom: number
  validUntil: number
  discount: number
  singleUsePerUser: boolean
  active: boolean
}

export interface ParsedCouponData {
  provided: boolean
  valid: boolean
  couponCode?: string
}

export type CouponValidationResult =
  | {
    valid: true
    discount: number
    campaign: CampaignDefinition
  }
  | {
    valid: false
    statusCode: 400 | 422
    message: string
    reason: 'invalid_format' | 'unknown' | 'inactive' | 'not_started' | 'expired' | 'already_redeemed'
  }

interface ConfiguredCampaign {
  code: string
  validFrom: string
  validUntil: string
  discount: number
  singleUsePerUser?: boolean
  active?: boolean
}

const COUPON_CODE_PATTERN = /^[A-Za-z0-9_-]{3,32}$/

const DEFAULT_CAMPAIGNS: Record<string, CampaignDefinition> = {
  WMNSDY2019: {
    code: 'WMNSDY2019',
    validFrom: Date.parse('2019-03-07T23:00:00.000Z'),
    validUntil: Date.parse('2019-03-08T22:59:59.999Z'),
    discount: 75,
    singleUsePerUser: true,
    active: true
  },
  WMNSDY2020: {
    code: 'WMNSDY2020',
    validFrom: Date.parse('2020-03-07T23:00:00.000Z'),
    validUntil: Date.parse('2020-03-08T22:59:59.999Z'),
    discount: 60,
    singleUsePerUser: true,
    active: true
  },
  WMNSDY2021: {
    code: 'WMNSDY2021',
    validFrom: Date.parse('2021-03-07T23:00:00.000Z'),
    validUntil: Date.parse('2021-03-08T22:59:59.999Z'),
    discount: 60,
    singleUsePerUser: true,
    active: true
  },
  WMNSDY2022: {
    code: 'WMNSDY2022',
    validFrom: Date.parse('2022-03-07T23:00:00.000Z'),
    validUntil: Date.parse('2022-03-08T22:59:59.999Z'),
    discount: 60,
    singleUsePerUser: true,
    active: true
  },
  WMNSDY2023: {
    code: 'WMNSDY2023',
    validFrom: Date.parse('2023-03-07T23:00:00.000Z'),
    validUntil: Date.parse('2023-03-08T22:59:59.999Z'),
    discount: 60,
    singleUsePerUser: true,
    active: true
  },
  ORANGE2020: {
    code: 'ORANGE2020',
    validFrom: Date.parse('2020-05-03T23:00:00.000Z'),
    validUntil: Date.parse('2020-05-04T22:59:59.999Z'),
    discount: 50,
    singleUsePerUser: true,
    active: true
  },
  ORANGE2021: {
    code: 'ORANGE2021',
    validFrom: Date.parse('2021-05-03T23:00:00.000Z'),
    validUntil: Date.parse('2021-05-04T22:59:59.999Z'),
    discount: 40,
    singleUsePerUser: true,
    active: true
  },
  ORANGE2022: {
    code: 'ORANGE2022',
    validFrom: Date.parse('2022-05-03T23:00:00.000Z'),
    validUntil: Date.parse('2022-05-04T22:59:59.999Z'),
    discount: 40,
    singleUsePerUser: true,
    active: true
  },
  ORANGE2023: {
    code: 'ORANGE2023',
    validFrom: Date.parse('2023-05-03T23:00:00.000Z'),
    validUntil: Date.parse('2023-05-04T22:59:59.999Z'),
    discount: 40,
    singleUsePerUser: true,
    active: true
  }
}

export function getCampaign (couponCode: string): CampaignDefinition | undefined {
  if (!couponCode) {
    return undefined
  }
  const normalizedCode = couponCode.trim()
  if (config.has('application.couponCampaigns')) {
    const configured = config.get<ConfiguredCampaign[]>('application.couponCampaigns')
    if (Array.isArray(configured)) {
      const match = configured.find((campaign) => campaign.code === normalizedCode)
      if (match) {
        const validFrom = Date.parse(match.validFrom)
        const validUntil = Date.parse(match.validUntil)
        if (!Number.isNaN(validFrom) && !Number.isNaN(validUntil)) {
          return {
            code: match.code,
            validFrom,
            validUntil,
            discount: match.discount,
            singleUsePerUser: match.singleUsePerUser ?? true,
            active: match.active ?? true
          }
        }
      }
    }
  }
  return Object.prototype.hasOwnProperty.call(DEFAULT_CAMPAIGNS, normalizedCode) ? DEFAULT_CAMPAIGNS[normalizedCode] : undefined
}

export function parseCouponDataPayload (rawCouponData: unknown): ParsedCouponData {
  if (rawCouponData === undefined || rawCouponData === null || rawCouponData === '') {
    return { provided: false, valid: true }
  }
  if (typeof rawCouponData !== 'string') {
    return { provided: true, valid: false }
  }

  // Legacy frontend clients sent btoa(null) -> 'bnVsbA==' when no campaign coupon was entered
  if (rawCouponData === 'bnVsbA==') {
    return { provided: false, valid: true }
  }

  const trimmed = rawCouponData.trim()
  if (!/^[A-Za-z0-9+/=]+$/.test(trimmed) || trimmed.length % 4 !== 0) {
    return { provided: true, valid: false }
  }

  const decoded = Buffer.from(trimmed, 'base64').toString('utf8').trim()
  if (!decoded || decoded === 'null' || decoded === 'undefined') {
    return { provided: false, valid: true }
  }

  // Client-supplied timestamp segments are intentionally ignored; server UTC time is authoritative.
  const [rawCode] = decoded.split('-')
  const couponCode = rawCode?.trim()
  if (!couponCode || !COUPON_CODE_PATTERN.test(couponCode)) {
    return { provided: true, valid: false }
  }

  return { provided: true, valid: true, couponCode }
}

export async function validateCampaignCoupon ({
  couponCode,
  userId,
  basketId,
  nowUtc = Date.now()
}: {
  couponCode: string
  userId?: number | null
  basketId?: number | null
  nowUtc?: number
}): Promise<CouponValidationResult> {
  const trimmedCode = couponCode.trim()
  if (!COUPON_CODE_PATTERN.test(trimmedCode)) {
    return {
      valid: false,
      statusCode: 400,
      message: 'Invalid coupon code.',
      reason: 'invalid_format'
    }
  }

  const campaign = getCampaign(trimmedCode)
  if (!campaign) {
    return {
      valid: false,
      statusCode: 400,
      message: 'Invalid coupon code.',
      reason: 'unknown'
    }
  }

  if (!campaign.active) {
    return {
      valid: false,
      statusCode: 422,
      message: 'Coupon code is invalid or expired.',
      reason: 'inactive'
    }
  }

  if (nowUtc < campaign.validFrom) {
    return {
      valid: false,
      statusCode: 422,
      message: 'Coupon code is invalid or expired.',
      reason: 'not_started'
    }
  }

  if (nowUtc > campaign.validUntil) {
    return {
      valid: false,
      statusCode: 422,
      message: 'Coupon code is invalid or expired.',
      reason: 'expired'
    }
  }

  if (campaign.singleUsePerUser) {
    const whereClause = userId != null
      ? { UserId: userId, couponCode: campaign.code }
      : { BasketId: basketId ?? null, couponCode: campaign.code }
    const existingRedemption = await CouponRedemptionModel.findOne({ where: whereClause })
    if (existingRedemption != null) {
      return {
        valid: false,
        statusCode: 422,
        message: 'Coupon code has already been redeemed.',
        reason: 'already_redeemed'
      }
    }
  }

  return {
    valid: true,
    discount: campaign.discount,
    campaign
  }
}

export async function recordCouponRedemption ({
  couponCode,
  userId,
  basketId
}: {
  couponCode: string
  userId?: number | null
  basketId?: number | null
}): Promise<void> {
  await CouponRedemptionModel.create({
    UserId: userId ?? null,
    BasketId: basketId ?? null,
    couponCode
  })
}
