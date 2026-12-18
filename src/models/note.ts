import db from '../db/connection';

export interface Note {
  id: number;
  user_id: number;
  folder_id: number | null;
  title: string;
  content: string;
  created_at: string;
  updated_at: string;
}

export function createNote(userId: number, title: string, content: string, folderId: number | null = null): Note {
  const stmt = db.prepare(
    'INSERT INTO notes (user_id, title, content, folder_id) VALUES (?, ?, ?, ?)'
  );
  const result = stmt.run(userId, title, content, folderId);
  return getNoteById(result.lastInsertRowid as number)!;
}

export function getNotesByUserId(userId: number): Note[] {
  const stmt = db.prepare(
    'SELECT * FROM notes WHERE user_id = ? ORDER BY updated_at DESC'
  );
  return stmt.all(userId) as Note[];
}

export function getNoteById(id: number): Note | undefined {
  const stmt = db.prepare('SELECT * FROM notes WHERE id = ?');
  return stmt.get(id) as Note | undefined;
}

export function updateNote(id: number, title: string, content: string, folderId: number | null = null): Note | undefined {
  const stmt = db.prepare(
    'UPDATE notes SET title = ?, content = ?, folder_id = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?'
  );
  stmt.run(title, content, folderId, id);
  return getNoteById(id);
}

export function getNotesByFolderId(userId: number, folderId: number): Note[] {
  const stmt = db.prepare(
    'SELECT * FROM notes WHERE user_id = ? AND folder_id = ? ORDER BY updated_at DESC'
  );
  return stmt.all(userId, folderId) as Note[];
}

export function getUnfiledNotes(userId: number): Note[] {
  const stmt = db.prepare(
    'SELECT * FROM notes WHERE user_id = ? AND folder_id IS NULL ORDER BY updated_at DESC'
  );
  return stmt.all(userId) as Note[];
}

export function moveNoteToFolder(noteId: number, folderId: number | null): void {
  const stmt = db.prepare(
    'UPDATE notes SET folder_id = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?'
  );
  stmt.run(folderId, noteId);
}

export function deleteNote(id: number): void {
  const stmt = db.prepare('DELETE FROM notes WHERE id = ?');
  stmt.run(id);
}

export function searchNotes(userId: number, query: string): Note[] {
  const stmt = db.prepare(
    'SELECT * FROM notes WHERE user_id = ? AND (title LIKE ? OR content LIKE ?) ORDER BY updated_at DESC'
  );
  const pattern = `%${query}%`;
  return stmt.all(userId, pattern, pattern) as Note[];
}
