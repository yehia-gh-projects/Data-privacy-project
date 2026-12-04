/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { describe, it, beforeEach, mock } from 'node:test'
import assert from 'node:assert/strict'
import config from 'config'
import { CouponRedemptionModel } from '../../models/couponRedemption'
import { BasketModel } from '../../models/basket'
import { parseCouponDataPayload, validateCampaignCoupon } from '../../lib/coupons'
import { applyCoupon } from '../../routes/coupon'

void describe('coupons', () => {
  beforeEach(() => {
    mock.restoreAll()
  })

  void describe('parseCouponDataPayload', () => {
    void it('treats empty or legacy null payloads as not provided', () => {
      assert.deepEqual(parseCouponDataPayload(undefined), { provided: false, valid: true })
      assert.deepEqual(parseCouponDataPayload(''), { provided: false, valid: true })
      assert.deepEqual(parseCouponDataPayload('bnVsbA=='), { provided: false, valid: true })
    })

    void it('rejects malformed non-base64 payloads', () => {
      assert.deepEqual(parseCouponDataPayload('not!base64'), { provided: true, valid: false })
      assert.deepEqual(parseCouponDataPayload(12345), { provided: true, valid: false })
    })

    void it('extracts couponCode while ignoring client timestamp', () => {
      const payload = Buffer.from('WMNSDY2019-1551999600000').toString('base64')
      assert.deepEqual(parseCouponDataPayload(payload), { provided: true, valid: true, couponCode: 'WMNSDY2019' })
    })
  })

  void describe('validateCampaignCoupon', () => {
    void it('rejects expired historical campaign coupons without leaking dates', async () => {
      const result = await validateCampaignCoupon({ couponCode: 'WMNSDY2019', userId: 1 })
      assert.equal(result.valid, false)
      if (!result.valid) {
        assert.equal(result.statusCode, 422)
        assert.equal(result.reason, 'expired')
        assert.equal(result.message, 'Coupon code is invalid or expired.')
        assert.ok(!result.message.includes('2019'))
      }
    })

    void it('rejects future-dated campaign coupons without leaking schedule details', async () => {
      const now = Date.now()
      mock.method(config, 'has', (key: string) => key === 'application.couponCampaigns')
      mock.method(config, 'get', () => [{
        code: 'FUTURE2099',
        validFrom: new Date(now + 86_400_000).toISOString(),
        validUntil: new Date(now + 172_800_000).toISOString(),
        discount: 20,
        singleUsePerUser: true,
        active: true
      }])

      const result = await validateCampaignCoupon({ couponCode: 'FUTURE2099', userId: 1, nowUtc: now })
      assert.equal(result.valid, false)
      if (!result.valid) {
        assert.equal(result.statusCode, 422)
        assert.equal(result.reason, 'not_started')
        assert.equal(result.message, 'Coupon code is invalid or expired.')
      }
    })

    void it('rejects inactive and unknown campaign coupons', async () => {
      const unknown = await validateCampaignCoupon({ couponCode: 'NOPE2026', userId: 1 })
      assert.equal(unknown.valid, false)
      if (!unknown.valid) {
        assert.equal(unknown.statusCode, 400)
        assert.equal(unknown.reason, 'unknown')
      }

      const now = Date.now()
      mock.method(config, 'has', (key: string) => key === 'application.couponCampaigns')
      mock.method(config, 'get', () => [{
        code: 'DISABLED26',
        validFrom: new Date(now - 60_000).toISOString(),
        validUntil: new Date(now + 60_000).toISOString(),
        discount: 15,
        active: false
      }])
      const inactive = await validateCampaignCoupon({ couponCode: 'DISABLED26', userId: 1, nowUtc: now })
      assert.equal(inactive.valid, false)
      if (!inactive.valid) {
        assert.equal(inactive.statusCode, 422)
        assert.equal(inactive.reason, 'inactive')
      }
    })

    void it('accepts an active campaign coupon within UTC bounds and rejects second redemption', async () => {
      const now = Date.now()
      mock.method(config, 'has', (key: string) => key === 'application.couponCampaigns')
      mock.method(config, 'get', () => [{
        code: 'SPRING2026',
        validFrom: new Date(now - 60_000).toISOString(),
        validUntil: new Date(now + 60_000).toISOString(),
        discount: 30,
        singleUsePerUser: true,
        active: true
      }])

      mock.method(CouponRedemptionModel, 'findOne', async () => null)
      const first = await validateCampaignCoupon({ couponCode: 'SPRING2026', userId: 42, nowUtc: now })
      assert.equal(first.valid, true)
      if (first.valid) {
        assert.equal(first.discount, 30)
      }

      mock.method(CouponRedemptionModel, 'findOne', async () => ({ id: 1, couponCode: 'SPRING2026' }))
      const second = await validateCampaignCoupon({ couponCode: 'SPRING2026', userId: 42, nowUtc: now })
      assert.equal(second.valid, false)
      if (!second.valid) {
        assert.equal(second.statusCode, 422)
        assert.equal(second.reason, 'already_redeemed')
      }
    })
  })

  void describe('applyCoupon route', () => {
    void it('rejects expired campaign coupon WMNSDY2019 with 422', async () => {
      const basket: any = { id: 1, UserId: 1, update: mock.fn(async () => {}) }
      mock.method(BasketModel, 'findByPk', async () => basket)
      const req: any = { params: { id: '1', coupon: 'WMNSDY2019' }, headers: {} }
      const res: any = { status: mock.fn(() => res), json: mock.fn(), send: mock.fn() }
      const next = mock.fn()

      await applyCoupon()(req, res, next)

      assert.equal(res.status.mock.calls[0].arguments[0], 422)
      assert.deepEqual(res.json.mock.calls[0].arguments[0], { error: 'Coupon code is invalid or expired.' })
      assert.deepEqual(basket.update.mock.calls[0].arguments[0], { coupon: null })
    })
  })
})
