import { Router, Request, Response } from 'express';
import { z } from 'zod';
import { requireAuth } from '../middleware/auth';
import {
  createNote,
  getNotesByUserId,
  getNoteById,
  updateNote,
  deleteNote,
  searchNotes,
} from '../models/note';

const router = Router();

router.use(requireAuth);

const noteSchema = z.object({
  title: z.string().min(1, 'Title is required').max(200),
  content: z.string().default(''),
});

router.get('/', (req: Request, res: Response) => {
  const q = req.query.q;
  const query = typeof q === 'string' ? q : '';
  const notes = query
    ? searchNotes(req.user!.id, query)
    : getNotesByUserId(req.user!.id);

  res.render('notes/dashboard', { notes, query, user: req.user });
});

router.get('/new', (req: Request, res: Response) => {
  res.render('notes/editor', { note: null, error: null, user: req.user });
});

router.get('/:id', (req: Request, res: Response) => {
  const note = getNoteById(parseInt(String(req.params.id), 10));

  if (!note || note.user_id !== req.user!.id) {
    res.status(404).redirect('/notes');
    return;
  }

  res.render('notes/editor', { note, error: null, user: req.user });
});

router.post('/', (req: Request, res: Response) => {
  try {
    const data = noteSchema.parse(req.body);
    const note = createNote(req.user!.id, data.title, data.content);
    res.redirect(`/notes/${note.id}`);
  } catch (err: any) {
    if (err.errors) {
      const messages = err.errors.map((e: any) => e.message);
      res.render('notes/editor', { note: null, error: messages.join(', '), user: req.user });
      return;
    }
    res.render('notes/editor', { note: null, error: 'Failed to create note', user: req.user });
  }
});

router.post('/:id', (req: Request, res: Response) => {
  const id = parseInt(String(req.params.id), 10);
  const note = getNoteById(id);

  if (!note || note.user_id !== req.user!.id) {
    res.status(404).redirect('/notes');
    return;
  }

  if (req.body._method === 'DELETE') {
    deleteNote(id);
    res.redirect('/notes');
    return;
  }

  try {
    const data = noteSchema.parse(req.body);
    updateNote(id, data.title, data.content);
    res.redirect(`/notes/${id}`);
  } catch (err: any) {
    if (err.errors) {
      const messages = err.errors.map((e: any) => e.message);
      res.render('notes/editor', { note, error: messages.join(', '), user: req.user });
      return;
    }
    res.render('notes/editor', { note, error: 'Failed to update note', user: req.user });
  }
});

export default router;
