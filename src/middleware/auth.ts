import { Request, Response, NextFunction } from 'express';
import jwt from 'jsonwebtoken';
import { config } from '../config';
import { getUserById, User } from '../models/user';

declare global {
  namespace Express {
    interface Request {
      user?: User;
    }
  }
}

export function requireAuth(req: Request, res: Response, next: NextFunction): void {
  const token = req.cookies?.token;

  if (!token) {
    res.redirect('/auth/login');
    return;
  }

  try {
    const payload = jwt.verify(token, config.jwtSecret) as { userId: number };
    const user = getUserById(payload.userId);

    if (!user) {
      res.clearCookie('token');
      res.redirect('/auth/login');
      return;
    }

    req.user = user;
    next();
  } catch {
    res.clearCookie('token');
    res.redirect('/auth/login');
  }
}
