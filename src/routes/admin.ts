import { Router, Request, Response } from 'express';
import { requireAuth } from '../middleware/auth';
import { requireAdmin } from '../middleware/admin';
import { getStats, getAllUsers, getAllNotes, toggleAdmin, deleteUser } from '../models/admin';

const router = Router();

router.use(requireAuth);
router.use(requireAdmin);

router.get('/', (req: Request, res: Response) => {
  const stats = getStats();
  res.render('admin/dashboard', { user: req.user, stats });
});

router.get('/users', (req: Request, res: Response) => {
  const users = getAllUsers();
  const success = typeof req.query.success === 'string' ? req.query.success : null;
  res.render('admin/users', { user: req.user, users, success });
});

router.post('/users/:id/toggle-admin', (req: Request, res: Response) => {
  const id = parseInt(String(req.params.id), 10);
  if (id === req.user!.id) {
    res.redirect('/admin/users?success=' + encodeURIComponent('Cannot change your own admin status'));
    return;
  }
  toggleAdmin(id);
  res.redirect('/admin/users?success=' + encodeURIComponent('Admin status updated'));
});

router.post('/users/:id/delete', (req: Request, res: Response) => {
  const id = parseInt(String(req.params.id), 10);
  if (id === req.user!.id) {
    res.redirect('/admin/users?success=' + encodeURIComponent('Cannot delete yourself'));
    return;
  }
  deleteUser(id);
  res.redirect('/admin/users?success=' + encodeURIComponent('User deleted'));
});

router.get('/stats', (req: Request, res: Response) => {
  const stats = getStats();
  res.render('admin/stats', { user: req.user, stats });
});

router.get('/notes', (req: Request, res: Response) => {
  const notes = getAllNotes();
  res.render('admin/notes', { user: req.user, notes });
});

export default router;
