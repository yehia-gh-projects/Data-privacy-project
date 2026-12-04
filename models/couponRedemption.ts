/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import {
  Model,
  type InferAttributes,
  type InferCreationAttributes,
  DataTypes,
  type CreationOptional,
  type Sequelize
} from 'sequelize'

class CouponRedemption extends Model<
InferAttributes<CouponRedemption>,
InferCreationAttributes<CouponRedemption>
> {
  declare id: CreationOptional<number>
  declare UserId: CreationOptional<number | null>
  declare BasketId: CreationOptional<number | null>
  declare couponCode: string
  declare redeemedAt: CreationOptional<Date>
}

const CouponRedemptionModelInit = (sequelize: Sequelize) => {
  CouponRedemption.init(
    {
      id: {
        type: DataTypes.INTEGER,
        primaryKey: true,
        autoIncrement: true
      },
      UserId: {
        type: DataTypes.INTEGER,
        allowNull: true
      },
      BasketId: {
        type: DataTypes.INTEGER,
        allowNull: true
      },
      couponCode: {
        type: DataTypes.STRING,
        allowNull: false
      },
      redeemedAt: {
        type: DataTypes.DATE,
        allowNull: false,
        defaultValue: DataTypes.NOW
      }
    },
    {
      tableName: 'CouponRedemptions',
      indexes: [
        {
          fields: ['UserId', 'couponCode']
        },
        {
          fields: ['BasketId', 'couponCode']
        }
      ],
      sequelize
    }
  )
}

export { CouponRedemption as CouponRedemptionModel, CouponRedemptionModelInit }
