import db from '../db/connection';

export interface User {
  id: number;
  email: string;
  name: string;
  password_hash: string;
  is_admin: number;
  created_at: string;
}

export function createUser(email: string, name: string, passwordHash: string): User {
  const userCount = (db.prepare('SELECT COUNT(*) as count FROM users').get() as any).count;
  const isAdmin = userCount === 0 ? 1 : 0;
  const stmt = db.prepare(
    'INSERT INTO users (email, name, password_hash, is_admin) VALUES (?, ?, ?, ?)'
  );
  const result = stmt.run(email, name, passwordHash, isAdmin);
  return getUserById(result.lastInsertRowid as number)!;
}

export function getUserByEmail(email: string): User | undefined {
  const stmt = db.prepare('SELECT * FROM users WHERE email = ?');
  return stmt.get(email) as User | undefined;
}

export function getUserById(id: number): User | undefined {
  const stmt = db.prepare('SELECT * FROM users WHERE id = ?');
  return stmt.get(id) as User | undefined;
}
