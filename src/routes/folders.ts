import { Router, Request, Response } from 'express';
import { z } from 'zod';
import { requireAuth } from '../middleware/auth';
import {
  createFolder,
  getFolderById,
  renameFolder,
  deleteFolder,
} from '../models/folder';
import {
  addMember,
  removeMember,
  getFolderMembers,
  updateMemberRole,
} from '../models/folder_member';
import { getUserByEmail } from '../models/user';

const router = Router();

router.use(requireAuth);

const folderSchema = z.object({
  name: z.string().min(1, 'Folder name is required').max(100),
});

const inviteSchema = z.object({
  email: z.string().email('Please enter a valid email address'),
  role: z.enum(['editor', 'viewer']).default('editor'),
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

router.get('/:id/members', (req: Request, res: Response) => {
  const id = parseInt(String(req.params.id), 10);
  const folder = getFolderById(id);

  if (!folder || folder.user_id !== req.user!.id) {
    res.status(404).redirect('/notes');
    return;
  }

  const members = getFolderMembers(id);
  res.render('folders/members', {
    folder,
    members,
    user: req.user,
    error: typeof req.query.error === 'string' ? req.query.error : null,
    success: typeof req.query.success === 'string' ? req.query.success : null,
  });
});

router.post('/:id/invite', (req: Request, res: Response) => {
  const id = parseInt(String(req.params.id), 10);
  const folder = getFolderById(id);

  if (!folder || folder.user_id !== req.user!.id) {
    res.status(404).redirect('/notes');
    return;
  }

  try {
    const data = inviteSchema.parse(req.body);

    if (data.email === req.user!.email) {
      res.redirect(`/folders/${id}/members?error=` + encodeURIComponent('You cannot invite yourself'));
      return;
    }

    const invitee = getUserByEmail(data.email);
    if (!invitee) {
      res.redirect(`/folders/${id}/members?error=` + encodeURIComponent('No user found with that email address'));
      return;
    }

    const result = addMember(id, invitee.id, data.role);
    if (!result) {
      res.redirect(`/folders/${id}/members?error=` + encodeURIComponent('This user is already a member of this folder'));
      return;
    }

    res.redirect(`/folders/${id}/members?success=` + encodeURIComponent(`${invitee.name} has been invited`));
  } catch (err: any) {
    if (err.errors) {
      res.redirect(`/folders/${id}/members?error=` + encodeURIComponent(err.errors[0].message));
      return;
    }
    res.redirect(`/folders/${id}/members?error=` + encodeURIComponent('Failed to invite user'));
  }
});

router.post('/:id/role/:userId', (req: Request, res: Response) => {
  const id = parseInt(String(req.params.id), 10);
  const userId = parseInt(String(req.params.userId), 10);
  const folder = getFolderById(id);

  if (!folder || folder.user_id !== req.user!.id) {
    res.status(404).redirect('/notes');
    return;
  }

  const role = req.body.role;
  if (role !== 'editor' && role !== 'viewer') {
    res.redirect(`/folders/${id}/members?error=` + encodeURIComponent('Invalid role'));
    return;
  }

  updateMemberRole(id, userId, role);
  res.redirect(`/folders/${id}/members?success=` + encodeURIComponent('Role updated'));
});

router.post('/:id/remove/:userId', (req: Request, res: Response) => {
  const id = parseInt(String(req.params.id), 10);
  const userId = parseInt(String(req.params.userId), 10);
  const folder = getFolderById(id);

  if (!folder || folder.user_id !== req.user!.id) {
    res.status(404).redirect('/notes');
    return;
  }

  removeMember(id, userId);
  res.redirect(`/folders/${id}/members?success=` + encodeURIComponent('Member removed'));
});

export default router;
