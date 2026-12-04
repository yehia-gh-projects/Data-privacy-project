/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { type Request, type Response, type NextFunction } from 'express'
import { BasketModel } from '../models/basket'
import * as security from '../lib/insecurity'
import { getCampaign, validateCampaignCoupon } from '../lib/coupons'

export function applyCoupon () {
  return async (req: Request, res: Response, next: NextFunction) => {
    try {
      const { params } = req
      const id = params.id
      const coupon: string | undefined | null = params.coupon ? decodeURIComponent(params.coupon) : undefined
      const basket = await BasketModel.findByPk(id)
      if (!basket) {
        next(new Error(`Basket with id=${id} does not exist.`))
        return
      }

      const discount = security.discountFromCoupon(coupon)
      if (discount) {
        await basket.update({ coupon: coupon?.toString() })
        return res.json({ discount })
      }

      if (coupon && getCampaign(coupon)) {
        const customer = security.authenticatedUsers.from(req)
        const userId = customer?.data?.id ?? basket.UserId ?? req.body?.UserId
        const validation = await validateCampaignCoupon({
          couponCode: coupon,
          userId,
          basketId: basket.id
        })
        if (!validation.valid) {
          await basket.update({ coupon: null })
          return res.status(validation.statusCode).json({ error: validation.message })
        }
        await basket.update({ coupon: validation.campaign.code })
        return res.json({ discount: validation.discount })
      }

      await basket.update({ coupon: null })
      return res.status(404).send('Invalid coupon.')
    } catch (error) {
      next(error)
    }
  }
}
