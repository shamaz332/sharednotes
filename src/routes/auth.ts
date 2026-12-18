import { Router, Request, Response } from 'express';
import bcrypt from 'bcryptjs';
import jwt from 'jsonwebtoken';
import { z } from 'zod';
import { config } from '../config';
import { createUser, getUserByEmail } from '../models/user';

const router = Router();

const registerSchema = z.object({
  email: z.string().email('Please enter a valid email address'),
  name: z.string().min(1, 'Name is required').max(100),
  password: z.string().min(6, 'Password must be at least 6 characters'),
  confirmPassword: z.string(),
}).refine((data) => data.password === data.confirmPassword, {
  message: 'Passwords do not match',
  path: ['confirmPassword'],
});

const loginSchema = z.object({
  email: z.string().email('Please enter a valid email address'),
  password: z.string().min(1, 'Password is required'),
});

function generateToken(userId: number): string {
  return jwt.sign({ userId }, config.jwtSecret, { expiresIn: config.jwtExpiresIn } as jwt.SignOptions);
}

router.get('/login', (req: Request, res: Response) => {
  if (req.cookies?.token) {
    res.redirect('/notes');
    return;
  }
  res.render('auth/login', { error: null, user: null });
});

router.get('/register', (req: Request, res: Response) => {
  if (req.cookies?.token) {
    res.redirect('/notes');
    return;
  }
  res.render('auth/register', { error: null, user: null });
});

router.post('/register', async (req: Request, res: Response) => {
  try {
    const data = registerSchema.parse(req.body);

    const existing = getUserByEmail(data.email);
    if (existing) {
      res.render('auth/register', { error: 'An account with this email already exists', user: null });
      return;
    }

    const passwordHash = await bcrypt.hash(data.password, config.bcryptRounds);
    const user = createUser(data.email, data.name, passwordHash);

    const token = generateToken(user.id);
    res.cookie('token', token, { httpOnly: true, sameSite: 'lax', maxAge: 7 * 24 * 60 * 60 * 1000 });
    res.redirect('/notes');
  } catch (err: any) {
    if (err.errors) {
      const messages = err.errors.map((e: any) => e.message);
      res.render('auth/register', { error: messages.join(', '), user: null });
      return;
    }
    res.render('auth/register', { error: 'Registration failed. Please try again.', user: null });
  }
});

router.post('/login', async (req: Request, res: Response) => {
  try {
    const data = loginSchema.parse(req.body);

    const user = getUserByEmail(data.email);
    if (!user) {
      res.render('auth/login', { error: 'Invalid email or password', user: null });
      return;
    }

    const valid = await bcrypt.compare(data.password, user.password_hash);
    if (!valid) {
      res.render('auth/login', { error: 'Invalid email or password', user: null });
      return;
    }

    const token = generateToken(user.id);
    res.cookie('token', token, { httpOnly: true, sameSite: 'lax', maxAge: 7 * 24 * 60 * 60 * 1000 });
    res.redirect('/notes');
  } catch (err: any) {
    if (err.errors) {
      const messages = err.errors.map((e: any) => e.message);
      res.render('auth/login', { error: messages.join(', '), user: null });
      return;
    }
    res.render('auth/login', { error: 'Login failed. Please try again.', user: null });
  }
});

router.post('/logout', (_req: Request, res: Response) => {
  res.clearCookie('token');
  res.redirect('/auth/login');
});

export default router;
