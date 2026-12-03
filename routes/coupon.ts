/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { type Request, type Response, type NextFunction } from 'express'
import * as z85 from 'z85'
import { BasketModel } from '../models/basket'
import * as security from '../lib/insecurity'

const expiredCampaignCoupons = new Set(['WMNSDY2019', 'WMNSDY2020', 'WMNSDY2021', 'WMNSDY2022'])
const months = ['JAN', 'FEB', 'MAR', 'APR', 'MAY', 'JUN', 'JUL', 'AUG', 'SEP', 'OCT', 'NOV', 'DEC']

function currentUtcMMMYY () {
  const now = new Date()
  return months[now.getUTCMonth()] + now.getUTCFullYear().toString().substring(2, 4)
}

function isValidForCurrentUtcMonth (coupon: string) {
  try {
    const decoded = z85.decode(coupon)
    if (!decoded) return false
    const match = decoded.toString().match(/^(JAN|FEB|MAR|APR|MAY|JUN|JUL|AUG|SEP|OCT|NOV|DEC)([0-9]{2})-[0-9]{2}$/)
    return match !== null && `${match[1]}${match[2]}` === currentUtcMMMYY()
  } catch {
    return false
  }
}

export function applyCoupon () {
  return async ({ params }: Request, res: Response, next: NextFunction) => {
    try {
      const id = params.id
      let coupon: string | undefined | null = params.coupon ? decodeURIComponent(params.coupon) : undefined

      if (coupon && expiredCampaignCoupons.has(coupon.trim().toUpperCase())) {
        return res.status(400).send('Invalid or expired coupon')
      }

      const discount = coupon && isValidForCurrentUtcMonth(coupon) ? security.discountFromCoupon(coupon) : undefined
      coupon = discount ? coupon : null

      const basket = await BasketModel.findByPk(id)
      if (!basket) {
        next(new Error(`Basket with id=${id} does not exist.`))
        return
      }

      await basket.update({ coupon: coupon?.toString() })
      if (discount) {
        return res.json({ discount })
      } else {
        return res.status(404).send('Invalid coupon.')
      }
    } catch (error) {
      next(error)
    }
  }
}
