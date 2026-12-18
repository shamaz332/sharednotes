import db from '../db/connection';

export interface Folder {
  id: number;
  user_id: number;
  name: string;
  created_at: string;
  note_count?: number;
}

export function createFolder(userId: number, name: string): Folder {
  const stmt = db.prepare('INSERT INTO folders (user_id, name) VALUES (?, ?)');
  const result = stmt.run(userId, name);
  return getFolderById(result.lastInsertRowid as number)!;
}

export function getFoldersByUserId(userId: number): Folder[] {
  const stmt = db.prepare(`
    SELECT f.*, COUNT(n.id) as note_count
    FROM folders f
    LEFT JOIN notes n ON n.folder_id = f.id
    WHERE f.user_id = ?
    GROUP BY f.id
    ORDER BY f.name ASC
  `);
  return stmt.all(userId) as Folder[];
}

export function getFolderById(id: number): Folder | undefined {
  const stmt = db.prepare('SELECT * FROM folders WHERE id = ?');
  return stmt.get(id) as Folder | undefined;
}

export function renameFolder(id: number, name: string): Folder | undefined {
  const stmt = db.prepare('UPDATE folders SET name = ? WHERE id = ?');
  stmt.run(name, id);
  return getFolderById(id);
}

export function deleteFolder(id: number): void {
  const stmt = db.prepare('DELETE FROM folders WHERE id = ?');
  stmt.run(id);
}
