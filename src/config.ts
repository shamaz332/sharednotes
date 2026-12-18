import path from 'path';
import crypto from 'crypto';

export const config = {
  port: parseInt(process.env.PORT || '3000', 10),
  jwtSecret: process.env.JWT_SECRET || crypto.randomBytes(32).toString('hex'),
  jwtExpiresIn: '7d',
  dbPath: process.env.DB_PATH || path.join(__dirname, '..', 'data', 'sharednotes.db'),
  bcryptRounds: 10,
};
