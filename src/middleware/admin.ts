import { Request, Response, NextFunction } from 'express';

export function requireAdmin(req: Request, res: Response, next: NextFunction): void {
  if (!req.user || !req.user.is_admin) {
    res.status(403).redirect('/notes');
    return;
  }
  next();
}
