import { Router, Request, Response } from 'express';
import { z } from 'zod';
import { requireAuth } from '../middleware/auth';
import {
  createFolder,
  getFolderById,
  renameFolder,
  deleteFolder,
} from '../models/folder';

const router = Router();

router.use(requireAuth);

const folderSchema = z.object({
  name: z.string().min(1, 'Folder name is required').max(100),
});

router.post('/', (req: Request, res: Response) => {
  try {
    const data = folderSchema.parse(req.body);
    createFolder(req.user!.id, data.name);
    res.redirect('/notes');
  } catch (err: any) {
    if (err.errors) {
      res.redirect('/notes?error=' + encodeURIComponent(err.errors[0].message));
      return;
    }
    res.redirect('/notes?error=' + encodeURIComponent('Failed to create folder'));
  }
});

router.post('/:id/rename', (req: Request, res: Response) => {
  const id = parseInt(String(req.params.id), 10);
  const folder = getFolderById(id);

  if (!folder || folder.user_id !== req.user!.id) {
    res.status(404).redirect('/notes');
    return;
  }

  try {
    const data = folderSchema.parse(req.body);
    renameFolder(id, data.name);
    res.redirect('/notes?folder=' + id);
  } catch (err: any) {
    if (err.errors) {
      res.redirect('/notes?folder=' + id + '&error=' + encodeURIComponent(err.errors[0].message));
      return;
    }
    res.redirect('/notes?folder=' + id + '&error=' + encodeURIComponent('Failed to rename folder'));
  }
});

router.post('/:id/delete', (req: Request, res: Response) => {
  const id = parseInt(String(req.params.id), 10);
  const folder = getFolderById(id);

  if (!folder || folder.user_id !== req.user!.id) {
    res.status(404).redirect('/notes');
    return;
  }

  deleteFolder(id);
  res.redirect('/notes');
});

export default router;
