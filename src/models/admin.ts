import db from '../db/connection';
import { User } from './user';

export interface PlatformStats {
  totalUsers: number;
  totalNotes: number;
  totalFolders: number;
  totalSharedFolders: number;
  totalMembers: number;
}

export function getStats(): PlatformStats {
  const totalUsers = (db.prepare('SELECT COUNT(*) as count FROM users').get() as any).count;
  const totalNotes = (db.prepare('SELECT COUNT(*) as count FROM notes').get() as any).count;
  const totalFolders = (db.prepare('SELECT COUNT(*) as count FROM folders').get() as any).count;
  const totalSharedFolders = (db.prepare(
    'SELECT COUNT(DISTINCT folder_id) as count FROM folder_members'
  ).get() as any).count;
  const totalMembers = (db.prepare('SELECT COUNT(*) as count FROM folder_members').get() as any).count;

  return { totalUsers, totalNotes, totalFolders, totalSharedFolders, totalMembers };
}

export function getAllUsers(): User[] {
  return db.prepare('SELECT * FROM users ORDER BY created_at DESC').all() as User[];
}

export interface AdminNote {
  id: number;
  title: string;
  content: string;
  created_at: string;
  updated_at: string;
  user_id: number;
  user_name: string;
  user_email: string;
  folder_name: string | null;
}

export function getAllNotes(): AdminNote[] {
  return db.prepare(`
    SELECT n.*, u.name as user_name, u.email as user_email, f.name as folder_name
    FROM notes n
    JOIN users u ON n.user_id = u.id
    LEFT JOIN folders f ON n.folder_id = f.id
    ORDER BY n.updated_at DESC
  `).all() as AdminNote[];
}

export function toggleAdmin(userId: number): void {
  db.prepare('UPDATE users SET is_admin = CASE WHEN is_admin = 1 THEN 0 ELSE 1 END WHERE id = ?').run(userId);
}

export function deleteUser(userId: number): void {
  db.prepare('DELETE FROM folder_members WHERE user_id = ?').run(userId);
  db.prepare('DELETE FROM notes WHERE user_id = ?').run(userId);
  db.prepare('DELETE FROM folders WHERE user_id = ?').run(userId);
  db.prepare('DELETE FROM users WHERE id = ?').run(userId);
}

export function getUserCount(): number {
  return (db.prepare('SELECT COUNT(*) as count FROM users').get() as any).count;
}
