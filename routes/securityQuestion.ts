/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { type Request, type Response, type NextFunction } from 'express'
import { SecurityAnswerModel } from '../models/securityAnswer'
import { UserModel } from '../models/user'
import { SecurityQuestionModel } from '../models/securityQuestion'
import { selectDecoyQuestion } from '../lib/passwordReset'

export function securityQuestion () {
  return async ({ query }: Request, res: Response, next: NextFunction) => {
    const email = query.email
    if (typeof email !== 'string' || email.trim() === '') {
      return res.status(400).json({ error: 'Email address is required.' })
    }
    try {
      const normalizedEmail = email.trim()
      const answer = await SecurityAnswerModel.findOne({
        include: [{
          model: UserModel,
          where: { email: normalizedEmail }
        }]
      })
      if (answer != null) {
        const question = await SecurityQuestionModel.findByPk(answer.SecurityQuestionId)
        if (question != null) {
          return res.json({ question })
        }
      }
      const allQuestions = await SecurityQuestionModel.findAll({ order: [['id', 'ASC']] })
      const decoyQuestion = selectDecoyQuestion(normalizedEmail, allQuestions)
      return res.json(decoyQuestion != null ? { question: decoyQuestion } : {})
    } catch (error) {
      next(error)
    }
  }
}
