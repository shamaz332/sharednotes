import { Router, Request, Response } from 'express';
import { z } from 'zod';
import { requireAuth } from '../middleware/auth';
import {
  createNote,
  getNotesByUserId,
  getNoteById,
  getNotesByFolderId,
  getUnfiledNotes,
  updateNote,
  deleteNote,
  searchNotes,
  moveNoteToFolder,
} from '../models/note';
import { getFoldersByUserId, getFolderById } from '../models/folder';
import { canAccessFolder, getSharedFolders } from '../models/folder_member';

const router = Router();

router.use(requireAuth);

const noteSchema = z.object({
  title: z.string().min(1, 'Title is required').max(200),
  content: z.string().default(''),
  folder_id: z.string().optional(),
});

function parseFolderId(value: string | undefined): number | null {
  if (!value || value === '' || value === 'none') return null;
  const parsed = parseInt(value, 10);
  return isNaN(parsed) ? null : parsed;
}

router.get('/', (req: Request, res: Response) => {
  const q = req.query.q;
  const query = typeof q === 'string' ? q : '';
  const folderParam = req.query.folder;
  const folderId = typeof folderParam === 'string' ? folderParam : '';
  const folders = getFoldersByUserId(req.user!.id);
  const sharedFolders = getSharedFolders(req.user!.id);

  let notes;
  let activeFolder: string = '';
  let sharedFolderView = false;

  if (query) {
    notes = searchNotes(req.user!.id, query);
  } else if (folderId === 'unfiled') {
    notes = getUnfiledNotes(req.user!.id);
    activeFolder = 'unfiled';
  } else if (folderId && folderId.startsWith('shared-')) {
    const sharedId = parseInt(folderId.replace('shared-', ''), 10);
    const access = canAccessFolder(sharedId, req.user!.id);
    if (access) {
      const folder = getFolderById(sharedId);
      if (folder) {
        notes = getNotesByFolderId(folder.user_id, sharedId);
        activeFolder = folderId;
        sharedFolderView = true;
      } else {
        notes = getNotesByUserId(req.user!.id);
      }
    } else {
      notes = getNotesByUserId(req.user!.id);
    }
  } else if (folderId && folderId !== '') {
    const id = parseInt(folderId, 10);
    const folder = getFolderById(id);
    if (folder && folder.user_id === req.user!.id) {
      notes = getNotesByFolderId(req.user!.id, id);
      activeFolder = folderId;
    } else {
      notes = getNotesByUserId(req.user!.id);
    }
  } else {
    notes = getNotesByUserId(req.user!.id);
  }

  res.render('notes/dashboard', { notes, query, user: req.user, folders, activeFolder, sharedFolders, sharedFolderView });
});

router.get('/new', (req: Request, res: Response) => {
  const folders = getFoldersByUserId(req.user!.id);
  const preselect = typeof req.query.folder === 'string' ? req.query.folder : '';
  res.render('notes/editor', { note: null, error: null, user: req.user, folders, preselectFolder: preselect, sharedAccess: null, isOwner: true });
});

router.get('/:id', (req: Request, res: Response) => {
  const note = getNoteById(parseInt(String(req.params.id), 10));

  if (!note) {
    res.status(404).redirect('/notes');
    return;
  }

  const isOwner = note.user_id === req.user!.id;
  let sharedAccess: string | null = null;

  if (!isOwner && note.folder_id) {
    sharedAccess = canAccessFolder(note.folder_id, req.user!.id);
  }

  if (!isOwner && !sharedAccess) {
    res.status(404).redirect('/notes');
    return;
  }

  const folders = isOwner ? getFoldersByUserId(req.user!.id) : [];
  res.render('notes/editor', { note, error: null, user: req.user, folders, preselectFolder: '', sharedAccess, isOwner });
});

router.post('/', (req: Request, res: Response) => {
  const folders = getFoldersByUserId(req.user!.id);
  try {
    const data = noteSchema.parse(req.body);
    const folderId = parseFolderId(data.folder_id);
    const note = createNote(req.user!.id, data.title, data.content, folderId);
    res.redirect(`/notes/${note.id}`);
  } catch (err: any) {
    if (err.errors) {
      const messages = err.errors.map((e: any) => e.message);
      res.render('notes/editor', { note: null, error: messages.join(', '), user: req.user, folders, preselectFolder: '', sharedAccess: null, isOwner: true });
      return;
    }
    res.render('notes/editor', { note: null, error: 'Failed to create note', user: req.user, folders, preselectFolder: '', sharedAccess: null, isOwner: true });
  }
});

router.post('/:id', (req: Request, res: Response) => {
  const id = parseInt(String(req.params.id), 10);
  const note = getNoteById(id);

  if (!note) {
    res.status(404).redirect('/notes');
    return;
  }

  const isOwner = note.user_id === req.user!.id;
  let sharedAccess: string | null = null;

  if (!isOwner && note.folder_id) {
    sharedAccess = canAccessFolder(note.folder_id, req.user!.id);
  }

  if (!isOwner && !sharedAccess) {
    res.status(404).redirect('/notes');
    return;
  }

  if (req.body._method === 'DELETE') {
    if (!isOwner) {
      res.status(403).redirect('/notes');
      return;
    }
    deleteNote(id);
    res.redirect('/notes');
    return;
  }

  if (req.body._method === 'MOVE') {
    if (!isOwner) {
      res.status(403).redirect('/notes');
      return;
    }
    const folderId = parseFolderId(req.body.folder_id);
    moveNoteToFolder(id, folderId);
    res.redirect(`/notes/${id}`);
    return;
  }

  if (!isOwner && sharedAccess !== 'editor' && sharedAccess !== 'owner') {
    res.status(403).redirect('/notes');
    return;
  }

  const folders = isOwner ? getFoldersByUserId(req.user!.id) : [];
  try {
    const data = noteSchema.parse(req.body);
    const folderId = isOwner ? parseFolderId(data.folder_id) : note.folder_id;
    updateNote(id, data.title, data.content, folderId);
    res.redirect(`/notes/${id}`);
  } catch (err: any) {
    if (err.errors) {
      const messages = err.errors.map((e: any) => e.message);
      res.render('notes/editor', { note, error: messages.join(', '), user: req.user, folders, preselectFolder: '', sharedAccess, isOwner });
      return;
    }
    res.render('notes/editor', { note, error: 'Failed to update note', user: req.user, folders, preselectFolder: '', sharedAccess, isOwner });
  }
});

export default router;
