import db from '../db/connection';

export interface FolderMember {
  id: number;
  folder_id: number;
  user_id: number;
  role: string;
  invited_at: string;
  user_name?: string;
  user_email?: string;
}

export interface SharedFolder {
  id: number;
  name: string;
  user_id: number;
  owner_name: string;
  role: string;
  created_at: string;
  note_count?: number;
}

export function addMember(folderId: number, userId: number, role: string = 'editor'): FolderMember | null {
  try {
    const stmt = db.prepare(
      'INSERT INTO folder_members (folder_id, user_id, role) VALUES (?, ?, ?)'
    );
    const result = stmt.run(folderId, userId, role);
    return db.prepare('SELECT * FROM folder_members WHERE id = ?').get(result.lastInsertRowid) as FolderMember;
  } catch {
    return null;
  }
}

export function removeMember(folderId: number, userId: number): void {
  db.prepare('DELETE FROM folder_members WHERE folder_id = ? AND user_id = ?').run(folderId, userId);
}

export function getFolderMembers(folderId: number): FolderMember[] {
  return db.prepare(`
    SELECT fm.*, u.name AS user_name, u.email AS user_email
    FROM folder_members fm
    JOIN users u ON u.id = fm.user_id
    WHERE fm.folder_id = ?
    ORDER BY fm.invited_at
  `).all(folderId) as FolderMember[];
}

export function getSharedFolders(userId: number): SharedFolder[] {
  return db.prepare(`
    SELECT f.id, f.name, f.user_id, f.created_at, u.name AS owner_name, fm.role,
           (SELECT COUNT(*) FROM notes n WHERE n.folder_id = f.id) AS note_count
    FROM folder_members fm
    JOIN folders f ON f.id = fm.folder_id
    JOIN users u ON u.id = f.user_id
    WHERE fm.user_id = ?
    ORDER BY f.name
  `).all(userId) as SharedFolder[];
}

export function updateMemberRole(folderId: number, userId: number, role: string): void {
  db.prepare('UPDATE folder_members SET role = ? WHERE folder_id = ? AND user_id = ?').run(role, folderId, userId);
}

export function canAccessFolder(folderId: number, userId: number): string | null {
  const folder = db.prepare('SELECT user_id FROM folders WHERE id = ?').get(folderId) as { user_id: number } | undefined;
  if (!folder) return null;
  if (folder.user_id === userId) return 'owner';

  const member = db.prepare(
    'SELECT role FROM folder_members WHERE folder_id = ? AND user_id = ?'
  ).get(folderId, userId) as { role: string } | undefined;
  return member ? member.role : null;
}
