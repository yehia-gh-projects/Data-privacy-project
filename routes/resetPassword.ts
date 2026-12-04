/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { type Request, type Response, type NextFunction } from 'express'

import { SecurityAnswerModel } from '../models/securityAnswer'
import * as security from '../lib/insecurity'
import { UserModel } from '../models/user'
import {
  clearResetAttempts,
  invalidateUserSessions,
  isResetRateLimited,
  isStrongSecurityAnswer,
  recordFailedResetAttempt,
  validateNewPassword,
  verifySecurityAnswerHash
} from '../lib/passwordReset'

export function resetPassword () {
  return async (req: Request, res: Response, next: NextFunction) => {
    const { email, answer, new: newPassword, repeat: repeatPassword } = req.body ?? {}
    if (typeof email !== 'string' || typeof answer !== 'string' || email.trim() === '' || answer.trim() === '') {
      res.status(400).json({ error: 'Email and security answer are required.' })
      return
    }
    if (typeof newPassword !== 'string' || !newPassword || newPassword === 'undefined') {
      res.status(400).json({ error: res.__('Password cannot be empty.') })
      return
    }
    if (newPassword !== repeatPassword) {
      res.status(400).json({ error: res.__('New and repeated password do not match.') })
      return
    }

    const passwordError = validateNewPassword(newPassword, email)
    if (passwordError) {
      res.status(400).json({ error: passwordError })
      return
    }

    const normalizedEmail = email.trim().toLowerCase()
    const clientIp = req.ip ?? req.socket?.remoteAddress

    if (isResetRateLimited(normalizedEmail, clientIp)) {
      res.status(429).json({ error: 'Too many password reset attempts. Please try again later.' })
      return
    }

    try {
      const data = await SecurityAnswerModel.findOne({
        include: [{
          model: UserModel,
          where: { email: email.trim() }
        }]
      })

      const answerMatches = verifySecurityAnswerHash(answer, data?.answer)
      const answerAllowed = answerMatches && isStrongSecurityAnswer(answer)

      if (data == null || !answerAllowed) {
        recordFailedResetAttempt(normalizedEmail, clientIp)
        res.status(401).json({ error: 'Password reset verification failed.' })
        return
      }

      const user = await UserModel.findByPk(data.UserId)
      if (!user) {
        recordFailedResetAttempt(normalizedEmail, clientIp)
        res.status(401).json({ error: 'Password reset verification failed.' })
        return
      }

      if (security.hash(newPassword) === user.password) {
        res.status(422).json({ error: 'New password must differ from current password.' })
        return
      }

      const updatedUser = await user.update({ password: newPassword })
      clearResetAttempts(normalizedEmail, clientIp)
      invalidateUserSessions(updatedUser.id)
      res.json({
        status: 'success',
        user: {
          id: updatedUser.id,
          email: updatedUser.email
        }
      })
    } catch (error) {
      next(error)
    }
  }
}
